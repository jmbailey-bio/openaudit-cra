"""Free CLI. The workspace is always the launch directory."""
import sys
from .scanner import scan
from . import NAME


def main():
    args = sys.argv[1:]
    if args in (['--help'], ['-h']):
        print('openaudit-'+NAME+' [--sarif|--json'+'|--export-pins|--check-pins'+']')
        print('openaudit-cra bsi-check FILE|- [--json|--sarif]')
        print('openaudit-cra art14-clock --awareness RFC3339 [--help]')
        print('Reviews the current trusted workspace. Exit 0 pass, 1 findings above gate, 2 incomplete.')
        return 0
    if args[:1] in (["bsi-check"], ["art14-clock"]):
        from . import bsi, clock
        try:
            return (bsi if args[0] == "bsi-check" else clock).command(args[1:])
        except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError, IndexError, RecursionError):
            print("INCOMPLETE. Check the local inventory format, path or event timestamps.", file=sys.stderr)
            return 2
    if args not in ([], ['--json'], ['--sarif'], ['--export-pins'], ['--check-pins']):
        print('Unsupported argument', file=sys.stderr)
        return 2
    try:
        if args in (['--export-pins'],['--check-pins']):
            from . import scanner
            from .safety import encoded, capture
            files,_ = capture('cra')
            if args==['--export-pins']:
                print(encoded(scanner.pins(files)).decode())
                return 0
            result=scanner.compare(files,scanner.load_pins())
            print(encoded(result.counts()).decode())
            return int(bool(result.blocked()))
        result = scan()
        if args == ['--sarif']:
            print(result.sarif().decode())
        elif args == ['--json']:
            from .safety import encoded
            print(encoded(result.counts()).decode())
        else:
            import os
            print(result.markdown(licensed=bool(os.environ.get('POLAR_LICENSE_KEY'))))
        return int(bool(result.blocked()))
    except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError, IndexError, RecursionError):
        print('INCOMPLETE. Review local evidence freshness, supported formats, opt-in and file limits.', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
