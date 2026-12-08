import ipaddress
import json
ERROR="ERROR"
WARNING="WARNING"
MINPREFIX=16
MAXPREFIX=28
def parsenetwork(text):
    """Turn text like '10.0.0.0/16' into a network.
    Returns (network, None) if it works, or (None, error message) if not."""
    try:
        net=ipaddress.ip_network(text)
    except ValueError as error:
        return None, str(error)
    return net, None
def checkvpcrange(plan):
    """Check that the vpc range is valid, right size and private."""
    issues=[]
    vpc, error=parsenetwork(plan.get("vpc", ""))
    if vpc is None:
        issues.append((ERROR, "the vpc range is not valid: "+ error))
        return issues
    if not MINPREFIX<=vpc.prefixlen<=MAXPREFIX:
        issues.append((WARNING, f"the vpc range must be between /{MINPREFIX} and /{MAXPREFIX} in size"))
    if not vpc.is_private:
        issues.append((WARNING, f"the vpc range is not a private range"))
    return issues

def main():
    with open("plan.json", encoding="utf-8") as f:
        plan=json.load(f)
    issues=checkvpcrange(plan)
    if not issues:
        print("no problem found")
    for level, message in issues:
        print(level, "-", message)

main()