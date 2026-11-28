import json
import re

from django.shortcuts import render

from readiness.pipeline import analyse_report


def _split_pasted(text):
    """Pasted text may hold several reports separated by a line with only ---."""
    parts = re.split(r"^\s*---+\s*$", text, flags=re.MULTILINE)
    return [p.strip() for p in parts if p.strip()]


def _profile_cell(rows):
    """Summarise one licence profile for the summary table."""
    total = len(rows)
    ok = sum(1 for r in rows if r.get("status") == "available")
    bad = sum(1 for r in rows if r.get("status") in ("expired", "not_on_licence"))
    unknown = sum(1 for r in rows if r.get("status") == "unknown_age")
    if bad:
        cls = "expired"
        label = f"{ok}/{total} available"
    elif unknown:
        cls = "unknown_age"
        label = "age unknown"
    else:
        cls = "available"
        label = f"{ok}/{total} available"
    return {"label": label, "cls": cls}


def home(request):
    results = []
    profiles = []
    totals = []
    text_input = ""
    delay = 0

    if request.method == "POST":
        text_input = request.POST.get("text", "")
        try:
            delay = int(request.POST.get("delay") or 0)
        except ValueError:
            delay = 0

        # (name, text) pairs: uploaded files first, then pasted text
        items = []
        for f in request.FILES.getlist("files"):
            items.append((f.name, f.read().decode("utf-8", errors="ignore")))
        pasted = _split_pasted(text_input)
        for i, p in enumerate(pasted, 1):
            name = "Pasted report" if len(pasted) == 1 else f"Pasted report {i}"
            items.append((name, p))

        for name, text in items:
            if not text.strip():
                continue
            case = analyse_report(text, "web", delay)
            rows_by_profile = {}
            for row in case.get("evidence_register", []):
                rows_by_profile.setdefault(row.get("profile"), []).append(row)
            for p in rows_by_profile:
                if p not in profiles:
                    profiles.append(p)
            results.append({
                "name": name,
                "case": case,
                "case_json": json.dumps(case, indent=2),
                "rows_by_profile": rows_by_profile,
            })

        # build aligned cells and totals
        for p in profiles:
            totals.append({"profile": p, "reports_with_gaps": 0, "unknown": 0})
        for r in results:
            r["cells"] = []
            for idx, p in enumerate(profiles):
                rows = r["rows_by_profile"].get(p)
                if rows:
                    cell = _profile_cell(rows)
                    if cell["cls"] == "expired":
                        totals[idx]["reports_with_gaps"] += 1
                    elif cell["cls"] == "unknown_age":
                        totals[idx]["unknown"] += 1
                else:
                    cell = {"label": "-", "cls": ""}
                r["cells"].append(cell)

    return render(request, "readiness/home.html", {
        "results": results,
        "profiles": profiles,
        "totals": totals,
        "export": [{"name": r["name"], "case": r["case"]} for r in results],
        "delay_used": delay,
        "count": len(results),
        "text_input": text_input,
        "delay": delay,
    })