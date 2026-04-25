import re
from datetime import datetime
from typing import Dict, Optional


class LogParser:
    """
    Parses Apache/Nginx combined log format.
    Example log line:
    192.168.1.100 - - [25/Apr/2026:10:00:01 +0100] "GET /index.html HTTP/1.1" 200 1024
    """

    # Regex to extract key components from a standard combined log format
    LOG_PATTERN = re.compile(
        r'(?P<ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}) - - '
        r'\[(?P<timestamp>.*?)\] '
        r'"(?P<method>[A-Z]+) (?P<endpoint>.*?) HTTP/.*?" '
        r'(?P<status>\d{3}) '
        r'(?P<size>\d+|-)'
    )

    @classmethod
    def parse_line(cls, line: str) -> Optional[Dict]:
        """
        Parses a single log line and returns a dictionary of its components.
        Returns None if the line doesn't match the expected format.
        """
        match = cls.LOG_PATTERN.search(line)
        if not match:
            return None

        data = match.groupdict()
        
        # Convert status to integer for easier processing
        try:
            data['status'] = int(data['status'])
        except ValueError:
            pass # Keep as string if parsing fails, though regex \d{3} makes it unlikely
            
        # Parse timestamp string to datetime object
        try:
             # Example format: 25/Apr/2026:10:00:01 +0100
             time_str = data['timestamp'].split()[0] # ignore timezone for simpler processing
             data['datetime'] = datetime.strptime(time_str, "%d/%b/%Y:%H:%M:%S")
        except ValueError:
             data['datetime'] = None # Fallback if time parsing fails

        return data
