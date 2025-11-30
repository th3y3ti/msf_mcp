import requests
from fastmcp import FastMCP
from datetime import datetime, timedelta

mcp = FastMCP(name="Metasploit Module MCP Server")

# --- Configuration ---
GITHUB_REPO = 'rapid7/metasploit-framework'
TARGET_DIRS = (
    'modules/exploits/', 'modules/auxiliary/', 'modules/post/',
    'modules/payloads/', 'modules/encoders/', 'modules/nops/'
)

@mcp.tool()
def check_for_new_modules(days_to_check: int = 7) -> str:
    """
    Checks for Metasploit modules added/modified in the last N days 
    using the GitHub Compare API. Returns a formatted report string.
    """
    # 1. Initialize a list to hold the output lines
    output = []
    output.append(f"--- Checking for changes in the last {days_to_check} days ---")

    # 2. Find the commit SHA from 'days_to_check' ago
    since_date = (datetime.utcnow() - timedelta(days=days_to_check)).isoformat()
    
    resp_commit = requests.get(
        f"https://api.github.com/repos/{GITHUB_REPO}/commits",
        params={'until': since_date, 'per_page': 1}
    )

    if resp_commit.status_code != 200:
        return f"Error fetching base commit: {resp_commit.status_code}"

    try:
        base_sha = resp_commit.json()[0]['sha']
    except (IndexError, KeyError):
        return "Error: Could not find base commit."

    # 3. Compare baseline commit against master
    compare_url = f"https://api.github.com/repos/{GITHUB_REPO}/compare/{base_sha}...master"
    resp_compare = requests.get(compare_url)
    
    if resp_compare.status_code != 200:
        return f"Error fetching comparison: {resp_compare.status_code}"

    files = resp_compare.json().get('files', [])
    relevant_modules = []

    # 4. Filter the results
    for f in files:
        fname = f['filename']
        if fname.startswith(TARGET_DIRS) and fname.endswith('.rb') and f['status'] != 'removed':
            relevant_modules.append({
                'name': fname,
                'status': f['status'],
                'url': f.get('blob_url', 'N/A'),
                'raw_url': f.get('raw_url', 'N/A'),
                'patch': f.get('patch', 'No diff available')
            })

    # 5. Build the Summary String
    if not relevant_modules:
        return "No new or modified modules found."

    output.append(f"Found {len(relevant_modules)} new/updated modules:\n")
    
    for mod in relevant_modules:
        status_label = "[NEW]" if mod['status'] == 'added' else "[UPDATED]"
        
        output.append(f"{status_label} {mod['status'].capitalize()}: {mod['name']}")
        output.append(f"   - View: {mod['url']}")
        output.append(f"   - Raw:  {mod['raw_url']}")
        output.append("   - Changes:")
        output.append("```diff")
        output.append(mod['patch']) # Add the diff content
        output.append("```")
        output.append("-" * 40)

    # 6. RETURN the final string (this is what the Inspector sees)
    return "\n".join(output)

if __name__ == "__main__":
    mcp.run()