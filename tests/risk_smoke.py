from src.risk_assessment import calculate_risk

tests = [
    (5, 5, (25, "CRITICAL", 7)),
    (4, 5, (20, "CRITICAL", 7)),
    (4, 4, (16, "HIGH", 30)),
    (3, 4, (12, "HIGH", 30)),
    (3, 3, (9, "MODERATE", 60)),
    (2, 3, (6, "MODERATE", 60)),
    (1, 5, (5, "LOW", 90)),
    (1, 1, (1, "LOW", 90))
]

for likelihood, impact, expected in tests:
    result = calculate_risk(likelihood, impact)
    assert result == expected, (result, expected)
    print(f"PASS: {likelihood} x {impact} = {result}")

for likelihood, impact in [
    (0, 5), (6, 5), (True, 5), (3, -1)
]:
    try:
        calculate_risk(likelihood, impact)
    except ValueError:
        print(f"PASS: Rejected invalid input {likelihood}, {impact}")
    else:
        raise AssertionError("Invalid risk input accepted")

print("\nAll 12 risk scoring tests passed.")
