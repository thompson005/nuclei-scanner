"""Build a searchable index of all Nuclei templates for AI template selection."""
import os
import json

TEMPLATES_DIR = r"c:\Users\Vimalatithyan\OneDrive\Desktop\templates\new templates"
INDEX_PATH = os.path.join(os.path.dirname(__file__), "template_index.json")
TAGS_PATH = os.path.join(os.path.dirname(__file__), "template_tags_summary.json")


def build_index():
    index = []
    count = 0
    errors = 0

    for f in os.listdir(TEMPLATES_DIR):
        if not f.endswith(".yaml"):
            continue
        count += 1
        try:
            fpath = os.path.join(TEMPLATES_DIR, f)
            with open(fpath, "r", encoding="utf-8", errors="ignore") as fh:
                content = fh.read()

            name = ""
            severity = ""
            tags = ""
            desc = ""
            for line in content.split("\n")[:40]:
                stripped = line.strip()
                if stripped.startswith("name:"):
                    name = stripped[5:].strip().strip('"').strip("'")
                elif stripped.startswith("severity:"):
                    severity = stripped[9:].strip().strip('"').strip("'")
                elif stripped.startswith("tags:"):
                    tags = stripped[5:].strip().strip('"').strip("'")
                elif stripped.startswith("description:"):
                    desc = stripped[12:].strip().strip('"').strip("'")

            index.append({
                "file": f,
                "name": name[:120],
                "severity": severity[:20],
                "tags": tags[:200],
                "desc": desc[:200],
            })
        except Exception as e:
            errors += 1

    # Save full index
    with open(INDEX_PATH, "w") as fh:
        json.dump(index, fh)
    print(f"Indexed {count} templates, {errors} errors")

    # Build tag -> files mapping
    tag_map = {}
    for item in index:
        tag_list = [t.strip() for t in item["tags"].split(",") if t.strip()]
        for tag in tag_list:
            if tag not in tag_map:
                tag_map[tag] = []
            if len(tag_map[tag]) < 30:
                tag_map[tag].append(item["file"])

    with open(TAGS_PATH, "w") as fh:
        json.dump(tag_map, fh, indent=0)
    print(f"Unique tags: {len(tag_map)}")

    # Show top tags
    sorted_tags = sorted(tag_map.items(), key=lambda x: len(x[1]), reverse=True)
    print("Top 30 tags:")
    for tag, files in sorted_tags[:30]:
        print(f"  {tag}: {len(files)} templates")


if __name__ == "__main__":
    build_index()
