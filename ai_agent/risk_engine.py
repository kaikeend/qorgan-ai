def assess(points, missing, authorized):
    if missing:
        points["Недостаточно данных"] = 35
    score = max(0, min(100, sum(points.values())))
    severity = next(name for threshold, name in (
        (90, "critical"), (65, "high"), (30, "medium"), (10, "low"),
        (0, "informational")) if score >= threshold)
    if missing:
        verdict = "needs_review"
    elif authorized:
        verdict = "false_positive"
    elif score >= 65:
        verdict = "attack"
    else:
        verdict = "needs_review"
    return verdict, severity, score
