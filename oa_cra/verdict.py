"""Free, source-minimized PR and SARIF views. No commercial client."""
from __future__ import annotations
from collections import Counter
from dataclasses import dataclass
import gzip
import hashlib
import re
from urllib.parse import quote
from .safety import encoded, public_label, require, safe_rel

DIGESTS = ('CRA-HASH-CHANGED','CRA-HASH-MISSING')
LABELS = {
    'AG-013':'SSH key path', 'AG-014':'cloud credential path',
    'AG-015':'environment file', 'AG-016':'credential store',
    'AG-017':'token or secret store', 'AG-018':'private configuration',
    'AG-019':'linked input, private-read and outbound declarations',
    'CRA-HASH-CHANGED':'declared digest changed', 'CRA-HASH-MISSING':'declared digest missing',
}

def label_for(code,severity):
    if code not in LABELS:
        return code
    if code.startswith('AG-') and code!='AG-019':
        return LABELS[code] + (' access request' if severity in RANK[:2] else ' mention')
    return LABELS[code]

RANK = ('critical', 'high', 'medium', 'low')
PRODUCTS = {'cra': 'CRA', 'agentgate': 'AgentGate'}
PRICES = {
    'cra': 'Fix checks and a 24h review worksheet in the private CLI · $39/mo Pro | $119/mo Team',
    'agentgate': 'Medium+ policy checks in the private CLI · $29/mo Pro | $79/mo Team',
}


@dataclass(frozen=True)
class Row:
    rule: str
    severity: str
    location: str
    line: int
    package: str = ''
    kev: bool = False
    fix: bool = False
    confidence: float = 1.
    proof: tuple[str, ...] = ()

    def __post_init__(self):
        require(type(self.rule) is str and re.fullmatch(r'AG-[0-9]{3}|CRA-(?:KEV|ADVISORY|HASH-CHANGED|HASH-MISSING)', self.rule))
        require(self.severity in RANK and type(self.line) is int and 1 <= self.line < 2**31)
        require(type(self.confidence) in (int, float) and 0 <= self.confidence <= 1)
        require(type(self.kev) is bool and type(self.fix) is bool and type(self.package) is str)
        safe_rel(self.location)
        if self.rule in DIGESTS:
            require(type(self.proof) is tuple and len(self.proof)==3 and not self.kev and not self.fix)
            alg,a,b = self.proof
            require(alg in ('SHA-1','SHA-256','SHA-384','SHA-512','SHA3-256','SHA3-384','SHA3-512','MD5'))
            require(all(re.fullmatch('absent|[a-f0-9]{16}',k) for k in (a,b)))
            require((b=='absent') == (self.rule=='CRA-HASH-MISSING') and self.severity=='high')
        else:
            require(self.proof == ())

    def decision(self):
        if self.rule in DIGESTS:
            alg, old, new = self.proof
            return f'{label_for(self.rule,self.severity)} · {alg} · pin IDs {old} → {new}'
        if self.rule in LABELS:
            return self.rule+' · '+label_for(self.rule,self.severity)
        return self.rule

    def key(self):
        return (not (self.kev or self.rule in DIGESTS), self.confidence < .5, RANK.index(self.severity), self.location,
                self.line, self.rule, self.package, not self.fix, -self.confidence)


@dataclass(frozen=True)
class Result:
    tool: str
    grade: str
    rows: tuple[Row, ...]
    files: int
    both: bool = False
    checked_pins: int = 0

    def __post_init__(self):
        require(type(self.checked_pins) is int and self.checked_pins >= 0 and (self.tool=='cra' or self.checked_pins==0))
        require(self.tool in PRODUCTS and self.grade in ('A', 'B', 'C', 'D', 'F'))
        require(type(self.files) is int and 1 <= self.files <= 512 and type(self.both) is bool)
        require(type(self.rows) is tuple and len(self.rows) <= 50_000)
        for r in self.rows:
            require(type(r) is Row and (r.rule.startswith('CRA-') == (self.tool == 'cra')))
            require(r.kev == (r.rule == 'CRA-KEV'))

    def blocked(self):
        return sum((r.kev or r.rule in DIGESTS) if self.tool == 'cra' else (r.severity in RANK[:2] and r.confidence >= .5)
                   for r in self.rows)

    def counts(self):
        info = dict(grade=self.grade, gate='FAIL' if self.blocked() else 'PASS',
                    findings=len(self.rows), blocking=self.blocked(), files=self.files,
                    rules=dict(Counter(r.rule for r in self.rows)))

        if self.tool == 'cra':
            events=[{'rule':r.rule, 'manifest':public_label(r.location), 'package':public_label(r.package),
                     'algorithm':r.proof[0], 'before':r.proof[1], 'after':r.proof[2]}
                    for r in self.rows if r.rule in DIGESTS]
            info['integrity']={'status':('not_checked' if not self.checked_pins else 'review' if events else 'matched'),
                               'checked':self.checked_pins,'events':events}
        return info

    def markdown(self, *, licensed=False):
        require(type(licensed) is bool)
        cra = self.tool == 'cra'
        name = PRODUCTS[self.tool]
        gate = 'KEV' if cra else 'High/Critical'
        info = self.counts()
        if cra and self.checked_pins:
            gate = 'Digest and KEV'
        tally = f"{info['rules'].get('CRA-KEV',0)} CISA KEV" if cra else f"{info['blocking']} blocking"
        parts = [f"**OpenAudit {name} · Grade {self.grade}** · {gate} gate {info['gate']}",
                 f"{tally} · {len(self.rows)} {name} findings · {self.files} files checked", '']
        if cra:
            integrity=info['integrity']
            parts.append(f"Digest review · {integrity['status']} · {self.checked_pins} comparisons · {len(integrity['events'])} changes or omissions")
        for row in sorted(self.rows, key=Row.key)[:3]:
            if cra:
                label = public_label(row.package)
                extra = ('KEV match' if row.kev else 'no KEV match') + ' · ' + ('fix listed' if row.fix else 'fix unknown')
            else:
                label = public_label(row.location) + f':{row.line}'
                extra = row.decision() + (' · below gate confidence' if row.confidence < .5 else '')
            if row.rule in DIGESTS:
                extra = row.decision()
            parts.append(f'- `{label}` · {row.severity} · {extra}')
        if len(self.rows) > 5000:
            parts.append('SARIF lists the first 5,000 ranked findings. The gate uses every finding.')
        if not licensed:
            bundle = ' · $149/mo Cloud Bundle' + (' covers both Team editions' if self.both else '')
            parts.extend(['', f"{PRICES[self.tool]}{bundle} → Set `POLAR_LICENSE_KEY` only in trusted private CI."])
        return '\n'.join(parts).rstrip()

    def sarif(self):
        ranked = sorted(self.rows, key=Row.key)[:5000]
        rules = sorted({row.rule for row in ranked})
        results = []
        ordinal = Counter()
        for r in ranked:
            location = public_label(r.location)
            uri = quote(location, safe='/._-')
            label = public_label(r.package)
            text = (f'{label} · ' + ('KEV match' if r.kev else 'Advisory') +
                    (' · fix listed' if r.fix else ' · check fix status')) if self.tool == 'cra' else f'Review {r.rule} · {r.severity}'
            if r.rule in LABELS:
                text = (f'{label} · ' if self.tool=='cra' else '')+r.decision()
            level = {'critical': 'error', 'high': 'error', 'medium': 'warning', 'low': 'note'}[r.severity]
            binding = (r.rule, uri, r.line, label)
            if r.proof:
                binding += (r.proof[0],)
            ordinal[binding] += 1
            stamp = hashlib.sha256(encoded([*binding, ordinal[binding]])).hexdigest()
            results.append({'ruleId': r.rule, 'ruleIndex': rules.index(r.rule), 'level': level,
                            'message': {'text': text}, 'partialFingerprints': {'openaudit/v1': stamp},
                            'locations': [{'physicalLocation': {'artifactLocation': {'uri': uri},
                                           'region': {'startLine': r.line}}}]})
        driver = {'name': 'OpenAudit '+PRODUCTS[self.tool], 'semanticVersion': '1.1.0',
                  'rules': [{'id': r, 'shortDescription': {'text': 'OpenAudit check '+r+(' · '+LABELS[r] if r in LABELS else '')}} for r in rules]}
        payload = {'version': '2.1.0', 'runs': [{'tool': {'driver': driver}, 'results': results,
                   'automationDetails': {'id': 'openaudit-'+self.tool+'/'}}]}
        raw = encoded(payload)
        require(len(gzip.compress(raw, mtime=0)) <= 10_000_000)
        return raw
