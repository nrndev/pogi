"""Rebuilds addons.json.gz, the add-on catalog of the eks package, from the
recorded exchanges of the evaluation suite (CC0): every DescribeAddonVersions
and DescribeAddonConfiguration answer in wire/eks.

Run with the suite's Python:  python gen_addons.py ~/v11/.claude/fidelity/suite/wire/eks
"""
import glob, gzip, json, sys

addons, schemas = {}, {}
for f in sorted(glob.glob(sys.argv[1] + "/*.json")):
    for s in json.load(open(f))["steps"]:
        o = s["output"]
        if o["status"] != 200:
            continue
        path = s["input"]["path"]
        if s["operation"] == "DescribeAddonVersions" and "kubernetesVersion" not in path:
            for a in o["body"]["addons"]:
                old = addons.get(a["addonName"])
                if old is None or len(json.dumps(a)) > len(json.dumps(old)):
                    addons[a["addonName"]] = a
        elif s["operation"] == "DescribeAddonConfiguration":
            b = o["body"]
            v = b["addonVersion"] if not b["addonVersion"].startswith("{{") else "*"
            schemas.setdefault(b["addonName"], {})[v] = {k: b[k] for k in ("configurationSchema", "podIdentityConfiguration") if b.get(k) is not None}
with gzip.open("addons.json.gz", "wt", compresslevel=9) as w:
    json.dump({"addons": addons, "schemas": schemas}, w, separators=(",", ":"), sort_keys=True)
print(len(addons), "add-ons,", sum(len(v) for v in schemas.values()), "schemas")
