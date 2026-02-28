import argparse

from analyzer import analyze_flows, format_report, parse_flows


def main() -> None:
    parser = argparse.ArgumentParser(description="Analyze network traffic CSV logs")
    parser.add_argument("--input", required=True, help="Path to flow CSV file")
    args = parser.parse_args()

    flows = parse_flows(args.input)
    report = analyze_flows(flows)
    print(format_report(report))


if __name__ == "__main__":
    main()
