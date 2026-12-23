"""Search the regulatory knowledge base.

  python search.py                                      list the frameworks
  python search.py "who do we tell after a data leak"
  python search.py "keep audit logs" --framework PCIDSS --top 3
"""
import argparse

from grc.knowledge import load_frameworks
from grc.search import build_index

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("query", nargs="?")
    p.add_argument("--framework", help="search in one framework only")
    p.add_argument("--top", type=int, default=5)
    a = p.parse_args()

    frameworks = load_frameworks()
    if a.framework and a.framework not in frameworks:
        p.error(f"unknown framework {a.framework}. Choose from: {', '.join(frameworks)}")
    if not a.query:
        for f in frameworks.values():
            print(f"  {f['framework_id']:<10} {f['name']}, {f['version']}: {len(f['requirements'])} requirements")
        print(f"  Total: {sum(len(f['requirements']) for f in frameworks.values())}")
    else:
        results = build_index(frameworks).search(a.query, a.framework, a.top)
        for r in results:
            print(f"\n[{r['req_id']}] {r['title']}   (found by {' + '.join(r['found_by'])})"
                  f"{'  page ' + str(r['page']) if 'page' in r else ''}\n  {r.get('focus', r['text'])}")
        print("\nThese are candidates, not proof that the requirements are equivalent." if results else "Nothing found.")
