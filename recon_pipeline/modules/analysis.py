import os
import subprocess
import json
from config import TOOLS

class AnalysisModule:
    def __init__(self, results_dir):
        self.results_dir = results_dir
        self.analysis_dir = os.path.join(self.results_dir, "analysis")
        os.makedirs(self.analysis_dir, exist_ok=True)

    def run(self, live_txt):
        print("[*] Running Analysis Phase...")

        # 1. URL Discovery (gau, katana, waybackurls)
        print("  - URL Discovery (gau, katana, waybackurls)")
        gau_out = os.path.join(self.analysis_dir, "gau.txt")
        katana_out = os.path.join(self.analysis_dir, "katana.txt")
        wayback_out = os.path.join(self.analysis_dir, "waybackurls.txt")

        # Run tools (simplified)
        subprocess.run(f"cat {live_txt} | {TOOLS['gau']} > {gau_out}", shell=True, capture_output=True)
        subprocess.run(f"{TOOLS['katana']} -list {live_txt} -o {katana_out}", shell=True, capture_output=True)
        subprocess.run(f"cat {live_txt} | {TOOLS['waybackurls']} > {wayback_out}", shell=True, capture_output=True)

        # Merge Endpoints
        endpoints_json = os.path.join(self.analysis_dir, "endpoints.json")
        subprocess.run(f"cat {gau_out} {katana_out} {wayback_out} | sort -u | jq -R -s -c 'split(\"\\n\") | map(select(. != \"\"))' > {endpoints_json}", shell=True, capture_output=True)

        # 2. Parameter Discovery (arjun, paramspider)
        print("  - Parameter Discovery (arjun, paramspider)")
        params_out = os.path.join(self.analysis_dir, "parameters.json")
        subprocess.run(f"{TOOLS['arjun']} -i {live_txt} -oJ {params_out}", shell=True, capture_output=True)
        subprocess.run(f"{TOOLS['paramspider']} -l {live_txt} -o {self.analysis_dir}/paramspider.txt", shell=True, capture_output=True)

        # 3. JavaScript Analysis (LinkFinder, SecretFinder)
        print("  - JavaScript Analysis (LinkFinder, SecretFinder)")
        secrets_json = os.path.join(self.analysis_dir, "secrets.json")
        # LinkFinder example: linkfinder.py -i https://example.com/script.js -o cli
        # SecretFinder example: SecretFinder.py -i https://example.com/script.js -o cli
        # (Simplified: logic would be applied to all discovered JS files)

        # 4. Technology Detection (wappalyzer, whatweb)
        print("  - Technology Detection (Wappalyzer, WhatWeb)")
        tech_json = os.path.join(self.analysis_dir, "technologies.json")
        subprocess.run(f"{TOOLS['wappalyzer']} {live_txt} -o {tech_json}", shell=True, capture_output=True)
        subprocess.run(f"{TOOLS['whatweb']} -i {live_txt} --log-json={self.analysis_dir}/whatweb.json", shell=True, capture_output=True)

        return endpoints_json, params_out, secrets_json, tech_json
