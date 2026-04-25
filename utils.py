import json
import csv
from typing import List, Dict

def export_to_json(data: Dict, filename: str):
    """Exports data to a JSON file."""
    try:
        with open(filename, 'w') as f:
            json.dump(data, f, indent=4)
        print(f"[+] Report exported to JSON: {filename}")
    except Exception as e:
        print(f"[-] Error exporting to JSON: {e}")


def export_to_csv(alerts: List[Dict], filename: str):
    """Exports alerts to a CSV file."""
    if not alerts:
        print("[-] No alerts to export to CSV.")
        return

    try:
        keys = alerts[0].keys()
        with open(filename, 'w', newline='') as f:
            dict_writer = csv.DictWriter(f, fieldnames=keys)
            dict_writer.writeheader()
            dict_writer.writerows(alerts)
        print(f"[+] Report exported to CSV: {filename}")
    except Exception as e:
         print(f"[-] Error exporting to CSV: {e}")
