import argparse
import sys
import os
import json
from parser import LogParser
from detector import IntrusionDetector
from utils import export_to_json, export_to_csv

def main():
    parser = argparse.ArgumentParser(description="Log Analyzer for Intrusion Detection")
    parser.add_argument("-f", "--file", required=True, help="Path to the log file to analyze")
    parser.add_argument("--json", help="Export report to JSON file", metavar="FILE")
    parser.add_argument("--csv", help="Export alerts to CSV file", metavar="FILE")
    parser.add_argument("--bf-threshold", type=int, default=5, help="Brute-force attempt threshold (default: 5)")
    parser.add_argument("--time-window", type=int, default=2, help="Time window for brute-force in minutes (default: 2)")
    parser.add_argument("--freq-threshold", type=int, default=100, help="High request frequency threshold (default: 100)")

    args = parser.parse_args()

    log_file = args.file

    if not os.path.exists(log_file):
        print(f"[-] Error: Log file '{log_file}' not found.")
        sys.exit(1)

    print(f"[*] Starting analysis on '{log_file}'...")
    
    detector = IntrusionDetector(
        brute_force_threshold=args.bf_threshold,
        time_window_minutes=args.time_window,
        freq_threshold=args.freq_threshold
    )

    processed_lines = 0
    parsed_lines = 0

    try:
        with open(log_file, 'r') as f:
            for line in f:
                processed_lines += 1
                parsed_data = LogParser.parse_line(line.strip())
                
                if parsed_data:
                    parsed_lines += 1
                    detector.analyze(parsed_data)
                    
    except Exception as e:
        print(f"[-] Error reading log file: {e}")
        sys.exit(1)

    # Perform final checks after processing all logs
    detector.finalize_analysis()

    print("\n" + "="*40)
    print("      ANALYSIS COMPLETE")
    print("="*40)
    print(f"[*] Lines processed: {processed_lines}")
    print(f"[*] Lines successfully parsed: {parsed_lines}")
    
    summary = detector.get_summary()
    
    print("\n--- Summary ---")
    print(f"Total Alerts: {summary['total_alerts']}")
    print(f"Suspicious IPs: {summary['suspicious_ips_count']}")
    
    if summary['attack_types']:
        print("\n--- Detected Attack Types ---")
        for attack_type, count in summary['attack_types'].items():
            print(f"  - {attack_type}: {count}")

    if summary['suspicious_ips']:
        print("\n--- Suspicious IPs ---")
        for ip in summary['suspicious_ips']:
             print(f"  - {ip}")

    if summary['top_requesting_ips']:
         print("\n--- Top Requesting IPs ---")
         for ip, count in summary['top_requesting_ips'].items():
              print(f"  - {ip}: {count} requests")

    if args.json:
        # Include detailed alerts in JSON report
        full_report = summary.copy()
        full_report['alerts'] = detector.alerts
        export_to_json(full_report, args.json)

    if args.csv:
        export_to_csv(detector.alerts, args.csv)
        
    print("\n" + "="*40)

if __name__ == "__main__":
    main()
