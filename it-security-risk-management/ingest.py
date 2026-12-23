"""Upload a regulation that the platform has never seen.

  python ingest.py nis2.pdf --id NIS2 --name "NIS2 Directive"
  python ingest.py nis2.pdf --id NIS2 --name "NIS2 Directive" --show 21     only print article 21 in detail
  python ingest.py --remove NIS2                                            forget an uploaded regulation
"""
import argparse
from collections import Counter
from pathlib import Path

from grc.ingest import ingest, save_upload, who_must_act
from grc.knowledge import FRAMEWORKS, UPLOADS, load_frameworks


def show(requirement):
    print(f"\n[{requirement['ref']}] page {requirement['page']}  {requirement['title']}\n  {requirement['text']}")
    for o in requirement["obligations"]:
        print(f"    who: {o['actor']}  ({o['applies_to']})\n    {o['type']}: {o['action']} | {o['object'][:110]}")
        for label in ("deadlines", "conditions"):
            if o[label]:
                print(f"    {label}: {'; '.join(o[label])[:150]}")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("pdf", nargs="?")
    p.add_argument("--id", help="short id in capital letters, e.g. NIS2")
    p.add_argument("--name")
    p.add_argument("--show", help="article number to print in detail")
    p.add_argument("--remove", metavar="ID")
    a = p.parse_args()

    if a.remove:
        path = UPLOADS / f"{a.remove.lower()}.json"
        if not path.exists():
            p.error(f"{a.remove} is not an uploaded regulation")
        path.unlink()
        print(f"Removed {a.remove}")
    elif not (a.pdf and a.id and a.name):
        p.error("give the PDF, --id and --name")
    elif a.id in load_frameworks(FRAMEWORKS):
        p.error(f"{a.id} is a pre-loaded framework, choose another id")
    else:
        try:
            framework = ingest(Path(a.pdf).read_bytes(), a.id, a.name, file_name=Path(a.pdf).name)
        except (OSError, ValueError) as error:
            p.error(str(error))
        requirements = framework["requirements"]
        if a.show:
            chosen = [r for r in requirements if r["ref"].split("(")[0].split()[1] == a.show]
            for r in chosen:
                show(r)
            print(f"\n{len(chosen)} requirements in article {a.show}")
        else:
            save_upload(framework)
            for_whom = Counter(who_must_act(r) for r in requirements)
            print(f"{a.name}: {framework['clause_count']} clauses read, {len(requirements)} requirements found")
            print(f"  {for_whom['organization']} for organizations, {for_whom['public body']} for public bodies, "
                  f"{for_whom['unclear']} unclear")
            print("Extracted automatically: a person must check it. It is now searchable:")
            print(f'  python search.py "report an incident" --framework {a.id}')
