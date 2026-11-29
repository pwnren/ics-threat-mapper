"""Isolated, short-lived local mapping subprocess; never accepts executable rules."""
import json, sys
from ics_mapper import literal_map
if __name__=='__main__':
    try:
        d=json.load(sys.stdin)
        sys.stdout.write(json.dumps(literal_map(d['text'],d['index'],d['threshold'],d['fuzzy'],d['rules']),ensure_ascii=True))
    except Exception:
        sys.exit(1)
