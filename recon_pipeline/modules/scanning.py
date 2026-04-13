import os
import subprocess
import json
from config import TOOLS, TEMPLATES_DIR

class ScanningModule:
    def __init__(self, results_dir):
        self.results_dir = results_dir
        self.scanning_dir = os.path.join(self.results_dir, "scanning")
        os.makedirs(self.scanning_dir, exist_ok=True)

    def run(self, final_targets, selected_templates_json):
        print("[*] Running Nuclei Scanning Phase...")

        # 1. Load Selected Templates
        with open(selected_templates_json, 'r') as f:
            selected_templates = json.load(f)

        # 2. Prepare Template List for Nuclei
        # Create a temporary file with all template paths
        template_list_file = os.path.join(self.scanning_dir, "templates_to_run.txt")
        with open(template_list_file, 'w') as f:
            for t in selected_templates:
                f.write(f"{t['path']}\n")

        # 3. Execute Nuclei Scan
        print(f"  - Executing Nuclei Scan on {len(open(final_targets).readlines())} targets with {len(selected_templates)} templates.")
        nuclei_out = os.path.join(self.scanning_dir, "raw_nuclei.json")
        
        # Build Nuclei command
        # -l: targets file
        # -t: templates (we'll use the list file)
        # -rl: rate limit
        # -c: concurrency
        cmd = [
            TOOLS['nuclei'],
            "-l", final_targets,
            "-t", template_list_file,
            "-json",
            "-o", nuclei_out,
            "-rl", "100",
            "-c", "50"
        ]
        
        print(f"  - Command: {' '.join(cmd)}")
        subprocess.run(cmd, capture_output=True)

        print(f"  - Nuclei Scan complete! Results saved in: {nuclei_out}")
        return nuclei_out
