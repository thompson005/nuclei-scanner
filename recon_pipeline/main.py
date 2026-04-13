import os
import sys
import json
import argparse
import subprocess
from datetime import datetime

# Import local modules
from config import *
from modules.discovery import DiscoveryModule
from modules.analysis import AnalysisModule
from modules.ai_selection import AISelectionModule
from modules.aggregation import AggregationModule
from modules.scanning import ScanningModule

class ReconPipeline:
    def __init__(self, target_file):
        self.target_file = target_file
        self.timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.results_dir = os.path.join(OUTPUT_DIR, f"recon_{self.timestamp}")
        os.makedirs(self.results_dir, exist_ok=True)
        
        # Initialize modules
        self.discovery = DiscoveryModule(self.results_dir)
        self.analysis = AnalysisModule(self.results_dir)
        self.ai_selection = AISelectionModule(self.results_dir)
        self.aggregation = AggregationModule(self.results_dir)
        self.scanning = ScanningModule(self.results_dir)

    def run(self):
        print(f"[*] Starting Recon Pipeline for {self.target_file} at {self.timestamp}")

        # PHASE 1: DISCOVERY
        print("\n--- PHASE 1: DISCOVERY ---")
        live_hosts_json, live_txt = self.discovery.run(self.target_file)
        
        # PHASE 2: ANALYSIS
        print("\n--- PHASE 2: ANALYSIS ---")
        endpoints_json, parameters_json, secrets_json, technologies_json = self.analysis.run(live_txt)
        
        # PHASE 3: AI TEMPLATE SELECTION
        print("\n--- PHASE 3: AI TEMPLATE SELECTION ---")
        selected_templates = self.ai_selection.run(
            live_hosts_json, 
            endpoints_json, 
            parameters_json, 
            technologies_json
        )
        
        # PHASE 4: TARGET AGGREGATION
        print("\n--- PHASE 4: TARGET AGGREGATION ---")
        final_targets = self.aggregation.run(
            self.target_file, 
            live_txt, 
            endpoints_json, 
            parameters_json
        )
        
        # PHASE 5: NUCLEI SCANNING
        print("\n--- PHASE 5: NUCLEI SCANNING ---")
        scan_results = self.scanning.run(final_targets, selected_templates)
        
        print(f"\n[*] Pipeline complete! Results saved in: {self.results_dir}")

def main():
    parser = argparse.ArgumentParser(description="AI-Driven Recon Pipeline")
    parser.add_argument("-d", "--domains", required=True, help="Path to domains.txt (Bulk Domain List)")
    args = parser.parse_args()

    if not os.path.exists(args.domains):
        print(f"[!] Error: File {args.domains} not found.")
        sys.exit(1)

    pipeline = ReconPipeline(args.domains)
    pipeline.run()

if __name__ == "__main__":
    main()
