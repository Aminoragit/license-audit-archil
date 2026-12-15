"""Compare audited declarations as multisets. Shared by local and remote runs."""
from collections import Counter

def compare(records, before, after):
    if before==after:
        raise ValueError("Choose two different scans.")
    def find(key):
        hits = [r for r in records if r.get("scan_id")==key]
        if len(hits)!=1:
            raise ValueError("A scan ID is missing or ambiguous. Check the selected store.")
        return hits[0]
    left,right = find(before),find(after)
    if left["project"]!=right["project"]:
        raise ValueError("Different project aliases. Refusing an unrelated comparison.")
    def flags(item):
        return Counter((f["source"],f["license"],f["class"]) for f in item["findings"]
                       if f["class"]!="permissive")
    old,new = flags(left),flags(right)
    def describe(values):
        return [{"source":src,"license":lic,"class":kind,"count":n}
                for (src,lic,kind),n in sorted(values.items())]
    return {"project":right["project"],"before":before,"after":after,
            "before_findings":len(left["findings"]),"after_findings":len(right["findings"]),
            "added":describe(new-old),"still_flagged":describe(old&new),
            "no_longer_observed":describe(old-new),"review":sum(new.values())}
