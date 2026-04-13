import os
import subprocess
from config import TOOLS

class DiscoveryModule:
    def __init__(self, results_dir):
        self.results_dir = results_dir
        self.discovery_dir = os.path.join(self.results_dir, "discovery")
        os.makedirs(self.discovery_dir, exist_ok=True)

    def run(self, domains_txt):
        print("[*] Running Discovery Phase...")
        
        # 1. Subdomain Discovery
        print("  - Subdomain Discovery (Subfinder, Amass, Assetfinder, Chaos)")
        subfinder_out = os.path.join(self.discovery_dir, "subfinder.txt")
        amass_out = os.path.join(self.discovery_dir, "amass.txt")
        assetfinder_out = os.path.join(self.discovery_dir, "assetfinder.txt")
        chaos_out = os.path.join(self.discovery_dir, "chaos.txt")

        # Run tools (simplified examples)
        # In a real-world scenario, you would handle these more robustly
        subprocess.run(f"{TOOLS['subfinder']} -dL {domains_txt} -o {subfinder_out}", shell=True, capture_output=True)
        subprocess.run(f"{TOOLS['amass']} enum -df {domains_txt} -o {amass_out}", shell=True, capture_output=True)
        subprocess.run(f"cat {domains_txt} | {TOOLS['assetfinder']} --subs-only > {assetfinder_out}", shell=True, capture_output=True)
        # Note: Chaos usually requires an API key
        subprocess.run(f"{TOOLS['chaos']} -dL {domains_txt} -o {chaos_out}", shell=True, capture_output=True)

        # 2. Merge & Deduplicate
        print("  - Merging and Deduplicating Subdomains")
        merged_subs = os.path.join(self.discovery_dir, "all_subdomains.txt")
        subprocess.run(f"cat {subfinder_out} {amass_out} {assetfinder_out} {chaos_out} | sort -u > {merged_subs}", shell=True, capture_output=True)

        # 3. Live Detection (httpx)
        print("  - Live Detection (httpx)")
        live_txt = os.path.join(self.discovery_dir, "live.txt")
        live_json = os.path.join(self.discovery_dir, "live_hosts.json")
        subprocess.run(f"cat {merged_subs} | {TOOLS['httpx']} -json -o {live_json} > {live_txt}", shell=True, capture_output=True)

        return live_json, live_txt
