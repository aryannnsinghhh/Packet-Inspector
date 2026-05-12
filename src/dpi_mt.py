import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(__file__)), 'include'))
from dpi_engine import DPIEngine, Config


# Multi-threaded DPI Engine - Fixed Version
# Architecture: Reader -> LB threads -> FP threads -> Output
def printUsage(program):
    print(f'Usage: {program} <input.pcap> <output.pcap> [--block-ip ip] [--block-app app] [--block-domain dom] [--rules file] [--lbs n] [--fps n] [--verbose]')


def main(argv=None):
    argv = sys.argv if argv is None else argv
    if len(argv) < 3:
        printUsage(argv[0])
        return 1

    cfg = Config()
    input_file = argv[1]
    output_file = argv[2]
    block_ips = []
    block_apps = []
    block_domains = []
    rules_file = ''
    i = 3

    # Parse options
    while i < len(argv):
        a = argv[i]
        if a == '--block-ip' and i + 1 < len(argv):
            i += 1
            block_ips.append(argv[i])
        elif a == '--block-app' and i + 1 < len(argv):
            i += 1
            block_apps.append(argv[i])
        elif a == '--block-domain' and i + 1 < len(argv):
            i += 1
            block_domains.append(argv[i])
        elif a == '--rules' and i + 1 < len(argv):
            i += 1
            rules_file = argv[i]
        elif a == '--lbs' and i + 1 < len(argv):
            i += 1
            cfg.num_load_balancers = int(argv[i])
        elif a == '--fps' and i + 1 < len(argv):
            i += 1
            cfg.fps_per_lb = int(argv[i])
        elif a == '--verbose':
            cfg.verbose = True
        elif a in ('--help', '-h'):
            printUsage(argv[0])
            return 0
        i += 1

    # Create DPI engine
    engine = DPIEngine(cfg)

    # Initialize
    if not engine.initialize():
        return 1

    # Load rules from file if specified
    if rules_file:
        engine.loadRules(rules_file)

    # Apply command-line blocking rules
    for x in block_ips:
        engine.blockIP(x)
    for x in block_apps:
        engine.blockApp(x)
    for x in block_domains:
        engine.blockDomain(x)

    # Process the file
    if not engine.processFile(input_file, output_file):
        print('Failed to process file', file=sys.stderr)
        return 1

    print('\nProcessing complete!')
    print(f'Output written to: {output_file}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
