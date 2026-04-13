import os
import shutil
import re

base_dir = r"c:\Users\Vimalatithyan\OneDrive\Desktop\templates\nucleivault"

ignore_tags = {
    'cve', 'misc', 'sqli', 'xss', 'rce', 'lfi', 'ssrf', 'misconfig', 'exposure', 
    'network', 'high', 'medium', 'low', 'critical', 'info', 'production', 'fuzzing', 
    'auth-bypass', 'bypass', 'unauth', 'injection', 'xxe', 'csrf', 'redirect', 'crlf', 
    'open-redirect', 'dast', 'sast', 'vuln', 'vulnerability', 'generic', 'unknown', 
    'default-login', 'takeover', 'technologies', 'token-spray', 'fuzzer', 'cloud',
    'upload', 'file-upload', 'path-traversal', 'traversal', 'disclosure', 'leak',
    'oob', 'dos', 'malware', 'backdoor', 'c2', 'panel', 'debug', 'backup', 'config',
    'log', 'database', 'db', 'dashboard', 'admin', 'authenticated', 'unauthenticated',
    'intranet', 'external', 'internal', 'local', 'remote', 'blind', 'time-based',
    'error-based', 'boolean-based', 'logic-flaw', 'privesc', 'escalation', 'idor',
    'edb', 'packetstorm', 'wpscan', 'kev', 'cnvd', 'cnnvd', 'bugcrowd', 'hackerone',
    'huntr', 'cwe', 'owasp', 'xst', 'deserialization', 'ssti', 'hsts', 'cors',
    'graphql', 'api', 'rest', 'soap', 'xml', 'json', 'yaml', 'toml', 'ini', 'csv',
    'default', 'credentials', 'password', 'token', 'key', 'secret', 'jwt', 'cookie',
    'session', 'auth', 'oauth', 'saml', 'openid', 'sso', 'mfa', '2fa', 'otp', 'captcha',
    'rate-limit', 'brute-force', 'enum', 'enumeration', 'scan', 'recon', 'discovery'
}

tech_mappings = {
    'wp': 'wordpress',
    'wp-plugin': 'wordpress',
    'wp-theme': 'wordpress',
    'joomla': 'joomla',
    'drupal': 'drupal',
    'magento': 'magento',
    'apache': 'apache',
    'tomcat': 'apache-tomcat',
    'struts': 'apache-struts',
    'solr': 'apache-solr',
    'nginx': 'nginx',
    'php': 'php',
    'windows': 'microsoft',
    'microsoft': 'microsoft',
    'exchange': 'microsoft-exchange',
    'iis': 'microsoft-iis',
    'cisco': 'cisco',
    'oracle': 'oracle',
    'java': 'java',
    'spring': 'java-spring',
    'ruby': 'ruby',
    'rails': 'ruby-on-rails',
    'python': 'python',
    'django': 'python-django',
    'nodejs': 'nodejs',
    'express': 'nodejs',
    'atlassian': 'atlassian',
    'jira': 'atlassian-jira',
    'confluence': 'atlassian-confluence',
    'jenkins': 'jenkins',
    'docker': 'containers',
    'kubernetes': 'containers',
    'f5': 'f5',
    'sonicwall': 'sonicwall',
    'vbulletin': 'vbulletin'
}

def clean_tag(tag):
    tag = tag.lower().strip()
    # remove quotes
    tag = tag.replace('"', '').replace("'", "")
    return tag

def get_technology(content, filename):
    # Try finding tags line
    m = re.search(r'\ntags:\s*([^\n]+)', content, re.IGNORECASE)
    if m:
        tags = m.group(1).split(',')
        tags = [clean_tag(t) for t in tags]
        
        # Check specific mappings first
        for t in tags:
            if t in tech_mappings:
                return tech_mappings[t]
        
        # Exclude generics and CVEs
        for t in tags:
            if t in ignore_tags: continue
            if t.startswith('cve'): continue
            if t.startswith('edb'): continue
            if t.startswith('cnvd'): continue
            if len(t) < 2: continue
            # If we reached here, it's potentially a technology name!
            return t

    # Fallback to checking description/name
    content_lower = content.lower()
    for kw, val in tech_mappings.items():
        if f" {kw} " in content_lower or f" {kw}\n" in content_lower:
            return val
            
    # As a last resort, check filename for known keywords
    for kw, val in tech_mappings.items():
        if kw in filename.lower():
            return val
            
    if "cve-" in filename.lower():
        # group remaining cves in one folder
        return "cve"
        
    return "other"

def main():
    if not os.path.exists(base_dir):
        print(f"Directory {base_dir} does not exist.")
        return

    count = 0
    moved = 0
    
    # Process only files in the root of base_dir, not recursively
    for f in os.listdir(base_dir):
        path = os.path.join(base_dir, f)
        
        # skip directories
        if not os.path.isfile(path):
            continue
            
        if f.endswith('.yaml') or f.endswith('.yml'):
            count += 1
            try:
                with open(path, 'r', encoding='utf-8', errors='ignore') as fp:
                    content = fp.read()
            except Exception as e:
                print(f"Error reading {f}: {e}")
                continue
            
            tech = get_technology(content, f)
            # sanitize directory name
            tech = re.sub(r'[^a-zA-Z0-9_\-]', '_', tech)
            
            tech_dir = os.path.join(base_dir, tech)
            if not os.path.exists(tech_dir):
                os.makedirs(tech_dir)
                
            new_path = os.path.join(tech_dir, f)
            # handle case where file already exists
            counter = 1
            while os.path.exists(new_path):
                name, ext = os.path.splitext(f)
                new_path = os.path.join(tech_dir, f"{name}_{counter}{ext}")
                counter += 1
                
            try:
                shutil.move(path, new_path)
                moved += 1
            except Exception as e:
                print(f"Error moving {f}: {e}")

    print(f"Total YAML files found: {count}, Moved: {moved}")

if __name__ == "__main__":
    main()
