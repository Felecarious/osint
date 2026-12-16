
import json
import urllib.request
from pathlib import Path

local_path = Path("sherlock_project/resources/data.json")

official_url = (
    "https://raw.githubusercontent.com/"
    "sherlock-project/sherlock/master/"
    "sherlock_project/resources/data.json"
)

print("Loading your database...")
with open(local_path, encoding="utf-8") as f:
    local = json.load(f)

print("Checking official Sherlock database...")
request = urllib.request.Request(
    official_url,
    headers={"User-Agent": "Sherlock-Site-Comparison"}
)

with urllib.request.urlopen(request, timeout=30) as response:
    official = json.loads(response.read().decode("utf-8"))

existing = {name.casefold() for name in local if name != "$schema"}

candidates = {
    name: info
    for name, info in official.items()
    if name != "$schema"
    and name.casefold() not in existing
    and not info.get("isNSFW", False)
}

candidates = dict(sorted(candidates.items(), key=lambda x: x[0].casefold()))

print(f"\nNew eligible candidates found: {len(candidates)}")

for i, name in enumerate(candidates, 1):
    print(f"{i}. {name}")

if len(candidates) < 50:
    print("\nFewer than 50 candidates found.")
    print("No changes were made to your database.")
else:
    selected = dict(list(candidates.items())[:50])

    print("\nFirst 50 candidates are listed above.")
    confirm = input("Type ADD to merge these definitions: ")

    if confirm == "ADD":
        backup = local_path.with_name("data_before_add50.json")

        if backup.exists():
            print("Backup already exists. Rename it before continuing.")
        else:
            import shutil
            shutil.copy2(local_path, backup)

            local.update(selected)

            with open(local_path, "w", encoding="utf-8") as f:
                json.dump(local, f, indent=2, ensure_ascii=False)
                f.write("\n")

            print("\n50 definitions added!")
            print("Backup saved:", backup)
    else:
        print("Cancelled. No changes made.")
