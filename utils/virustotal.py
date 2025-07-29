import requests

def check_virustotal(file_hash, api_key):
    url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
    headers = {"x-apikey": api_key}

    try:
        response = requests.get(url, headers=headers, timeout=10)
    except requests.RequestException as req_err:
        return {"error": f"Connection error: {req_err}"}

    if response.status_code == 200:
        try:
            data = response.json()
            stats = data['data']['attributes']['last_analysis_stats']
            return {
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "undetected": stats.get("undetected", 0)
            }
        except (KeyError, ValueError) as parse_err:
            return {"error": f"Unexpected data format: {parse_err}"}
    elif response.status_code == 404:
        return {"error": "File hash not found on VirusTotal"}
    else:
        return {"error": f"VirusTotal API returned {response.status_code}"}
