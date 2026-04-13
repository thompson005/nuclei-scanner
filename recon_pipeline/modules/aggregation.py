import os
import subprocess
import json
from config import TOOLS

class AggregationModule:
    def __init__(self, results_dir):
        self.results_dir = results_dir
        self.aggregation_dir = os.path.join(self.results_dir, "aggregation")
        os.makedirs(self.aggregation_dir, exist_ok=True)

    def run(self, domains_txt, live_txt, endpoints_json, parameters_json):
        print("[*] Running Target Aggregation Phase...")

        # 1. Merge All Attack Surfaces
        print("  - Merging Attack Surfaces (Root Domains, Subdomains, Endpoints, Params)")
        raw_targets = os.path.join(self.aggregation_dir, "raw_targets.txt")
        
        with open(raw_targets, 'w') as out_f:
            # Root Domains
            with open(domains_txt, 'r') as f:
                out_f.write(f.read())
            
            # Subdomains (Live)
            with open(live_txt, 'r') as f:
                out_f.write(f.read())
            
            # All URLs (Endpoints)
            try:
                with open(endpoints_json, 'r') as f:
                    endpoints = json.load(f)
                    for e in endpoints:
                        out_f.write(f"{e}\n")
            except: pass

            # Parameterized URLs
            try:
                with open(parameters_json, 'r') as f:
                    params = json.load(f)
                    if isinstance(params, list):
                        for p in params:
                            out_f.write(f"{p}\n")
                    elif isinstance(params, dict):
                        for host, p_list in params.items():
                            for p in p_list:
                                out_f.write(f"{host}?{p}=FUZZ\n")
            except: pass

        # 2. Deduplicate & Normalize
        print("  - Deduplicating and Normalizing Targets")
        final_targets_file = os.path.join(self.aggregation_dir, "final_targets.txt")
        
        # Using sort -u for simple deduplication
        subprocess.run(f"cat {raw_targets} | sort -u > {final_targets_file}", shell=True, capture_output=True)
            
        print(f"  - Aggregated {len(open(final_targets_file).readlines())} Targets for Nuclei Scanning.")
        return final_targets_file
