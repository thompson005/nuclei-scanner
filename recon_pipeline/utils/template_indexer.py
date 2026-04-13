import os
import yaml
import json
import re
from config import TEMPLATES_DIR

class TemplateIndexer:
    def __init__(self, index_file="template_index.json"):
        self.index_file = index_file
        self.templates = []

    def build_index(self):
        print(f"[*] Building template index from {TEMPLATES_DIR}...")
        for root, _, files in os.walk(TEMPLATES_DIR):
            for file in files:
                if file.endswith(".yaml"):
                    file_path = os.path.join(root, file)
                    try:
                        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                            content = yaml.safe_load(f)
                            if not content or 'info' not in content:
                                continue
                            
                            info = content.get('info', {})
                            template_meta = {
                                "path": file_path,
                                "id": content.get('id', ''),
                                "name": info.get('name', ''),
                                "tags": info.get('tags', '').split(',') if isinstance(info.get('tags'), str) else [],
                                "severity": info.get('severity', 'info').lower(),
                                "metadata": info.get('metadata', {}),
                                "description": info.get('description', '')
                            }
                            self.templates.append(template_meta)
                    except Exception as e:
                        # Skip malformed files
                        continue
        
        with open(self.index_file, 'w') as f:
            json.dump(self.templates, f, indent=4)
        print(f"[*] Index built with {len(self.templates)} templates.")

    def load_index(self):
        if not os.path.exists(self.index_file):
            self.build_index()
        with open(self.index_file, 'r') as f:
            return json.load(f)
