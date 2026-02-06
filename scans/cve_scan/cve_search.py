import os
import csv
import requests

def download_exploitdb():
    """Download exploit-db CSV"""
    url = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
    response = requests.get(url)
    
    with open('utilities/exploits.csv', 'wb') as f:
        f.write(response.content)

def parse_service_string(service_string):
    """Extract product name and version from service banner"""
    if not service_string:
        return None, None
    
    parts = service_string.split()
    
    #first chunk is the service name
    service_name = parts[0].lower() if len(parts) > 1 else None
    
    #look for version in remaining chunks (number with at least one period)
    version = ""
    for part in parts[1:]:
        #check if it looks like a version (has digits and at least one period)
        if '.' in part and any(c.isdigit() for c in part):
            #clean up common chars (parentheses, trailing stuff)
            version = part.strip('()')
            break
    
    return service_name, version

def search_exploitdb(service_string: str) -> list[dict[str, str]]:
    """Search local exploit database
    
    Args:
        service_string (str): The string to get the service and version from

    Returns:
        (list[dict[str, str]]): A list containing dictionaries representing CVE information
    """
    if not os.path.exists('utilities/exploits.csv'):
        download_exploitdb()
    
    service_name, version = parse_service_string(service_string)
    
    if not service_name or not version: # Don't read database if no version or service was detected
        return []
    
    exploits = []
    with open('utilities/exploits.csv', 'r', encoding='utf-8', errors='ignore') as f:
        reader = csv.DictReader(f)
        
        for row in reader:
            description = row.get('description', '').lower()
            
            if service_name.lower() in description and version in description:
                exploits.append({
                    'id': row.get('id'),
                    'description': row.get('description'),
                    'type': row.get('type'),
                    'platform': row.get('platform')
                })
    
    return exploits
