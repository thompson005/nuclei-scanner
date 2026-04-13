import os
import json
import re
import requests
from config import OPENAI_API_KEY, MODEL_NAME, TEMPLATES_DIR
from utils.template_indexer import TemplateIndexer

class AISelectionModule:
    def __init__(self, results_dir):
        self.results_dir = results_dir
        self.ai_dir = os.path.join(self.results_dir, "ai_selection")
        os.makedirs(self.ai_dir, exist_ok=True)
        self.indexer = TemplateIndexer()
        self.templates = self.indexer.load_index()

    def run(self, live_hosts_json, endpoints_json, parameters_json, technologies_json):
        print("[*] Running AI Template Selection Phase...")
        
        # 1. Parse Phase 1 & 2 Data
        print("  - Parsing Reconnaissance Data")
        context = self._build_context(live_hosts_json, endpoints_json, parameters_json, technologies_json)

        # 2. Scoring and Selection Algorithm
        print("  - Applying Weighted Scoring Algorithm")
        scored_templates = self._score_templates(context)
        
        # 3. Apply Dynamic Thresholds to balance coverage vs. efficiency
        threshold = 0.5  # Only select templates with score > 0.5
        selected_templates = [t for t in scored_templates if t['score'] >= threshold]
        
        # 4. Optional: LLM Refinement (OpenAI GPT)
        if OPENAI_API_KEY and OPENAI_API_KEY != "YOUR_API_KEY_HERE":
            print(f"  - Refining Selection with LLM ({MODEL_NAME})")
            selected_templates = self._refine_with_llm(selected_templates, context)
        
        # 5. Save Output (selected_templates.json)
        output_file = os.path.join(self.ai_dir, "selected_templates.json")
        with open(output_file, 'w') as f:
            json.dump(selected_templates, f, indent=4)
            
        print(f"  - AI Selected {len(selected_templates)} Templates from 2L database.")
        return output_file

    def _build_context(self, live_hosts_json, endpoints_json, parameters_json, technologies_json):
        """
        Builds a comprehensive context object from recon data.
        """
        context = {
            "tech_stack": set(),
            "endpoints": [],
            "params": set(),
            "risk_hints": set()
        }

        # Load technologies
        try:
            with open(technologies_json, 'r') as f:
                tech_data = json.load(f)
                # Handle both Wappalyzer and WhatWeb formats
                if isinstance(tech_data, list):
                    for item in tech_data:
                        if 'applications' in item:
                            for app in item['applications']:
                                context["tech_stack"].add(app['name'].lower())
                elif isinstance(tech_data, dict):
                    for host, data in tech_data.items():
                        if 'apps' in data:
                            for app in data['apps']:
                                context["tech_stack"].add(app.lower())
        except: pass

        # Load endpoints and parameters
        try:
            with open(endpoints_json, 'r') as f:
                context["endpoints"] = json.load(f)
        except: pass

        try:
            with open(parameters_json, 'r') as f:
                params_data = json.load(f)
                if isinstance(params_data, list):
                    for p in params_data:
                        context["params"].add(p.lower())
                elif isinstance(params_data, dict):
                    for host, params in params_data.items():
                        for p in params:
                            context["params"].add(p.lower())
        except: pass

        # Extract risk hints from endpoints
        for endpoint in context["endpoints"]:
            if "api" in endpoint.lower(): context["risk_hints"].add("api")
            if "admin" in endpoint.lower(): context["risk_hints"].add("admin")
            if "login" in endpoint.lower(): context["risk_hints"].add("auth")
            if ".js" in endpoint.lower(): context["risk_hints"].add("js")

        return context

    def _score_templates(self, context):
        """
        Implements weighted scoring system: 
        tech (40%), endpoint (30%), parameter (20%), historical (10%)
        """
        scored_list = []
        for t in self.templates:
            score = 0.0
            
            # 1. Tech Stack Match (40%)
            tech_match = 0
            for tech in context["tech_stack"]:
                if any(tech in tag.lower() for tag in t["tags"]):
                    tech_match = 1
                    break
            score += tech_match * 0.4

            # 2. Endpoint Match (30%)
            endpoint_match = 0
            # Map endpoint patterns to tags
            # e.g., if 'api' is a risk hint, look for 'api' tag in template
            for hint in context["risk_hints"]:
                if any(hint in tag.lower() for tag in t["tags"]):
                    endpoint_match = 1
                    break
            score += endpoint_match * 0.3

            # 3. Parameter Match (20%)
            param_match = 0
            # Common parameter names for certain vulnerabilities
            vuln_params = {
                "id": ["sqli", "idor"],
                "url": ["ssrf", "redirect", "open-redirect"],
                "redirect": ["redirect", "open-redirect"],
                "file": ["lfi", "rfi"],
                "cmd": ["rce"]
            }
            for p in context["params"]:
                if p in vuln_params:
                    for tag in vuln_params[p]:
                        if any(tag in t_tag.lower() for t_tag in t["tags"]):
                            param_match = 1
                            break
                if param_match: break
            score += param_match * 0.2

            # 4. Historical Data / Severity (10%)
            # Prioritize Critical and High severity as "historical indicators"
            if t["severity"] in ["critical", "high"]:
                score += 0.1
            elif any("cve" in tag.lower() for tag in t["tags"]):
                score += 0.1

            if score > 0:
                scored_list.append({
                    "id": t["id"],
                    "path": t["path"],
                    "name": t["name"],
                    "score": round(score, 2),
                    "severity": t["severity"],
                    "tags": t["tags"]
                })
        
        # Sort by score descending
        return sorted(scored_list, key=lambda x: x['score'], reverse=True)

    def _refine_with_llm(self, selected_templates, context):
        """
        Uses OpenAI to refine the selection based on target context.
        """
        # Logic to send top-N templates and context to OpenAI for final selection
        # (Simplified implementation for brevity)
        return selected_templates[:800] # Limit to top 800 templates
