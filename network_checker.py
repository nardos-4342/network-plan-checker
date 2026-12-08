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
def checksubnets(plan):
    """check every subnet: valid, right size, inside the vpc, no overlaps."""
    issues=[]
    vpc, error=parsenetwork(plan.get("vpc", ""))
    seennames=set()
    goodsubnets=[]
    for subnet in plan.get("subnets", []):
        name=subnet.get("name", "(no name)")
        if name in seennames:
            issues.append((ERROR, f"two subnets share the same name; {name}"))
        seennames.add(name)
        net, error=parsenetwork(subnet.get("range", ""))
        if net is None:
            issues.append((ERROR, f"subnet {name} has an invalid range: {error}"))
            continue
        if not MINPREFIX<=net.prefixlen<=MAXPREFIX:
            issues.append((ERROR, f"subnet {name} must be between /{MINPREFIX} and /{MAXPREFIX} in size"))
        if vpc is not None and not net.subnet_of(vpc):
            issues.append((ERROR, f"Subnet {name} is not inside the vpc range"))
        goodsubnets.append((name, net))
    for i in range(len(goodsubnets)):
        for j in range(i+1, len(goodsubnets)):
            namea, neta=goodsubnets[i]
            nameb, netb=goodsubnets[j]
            if neta.overlaps(netb):
                issues.append((ERROR, f"subnets {namea} overlaps subnet {nameb}"))
    return issues


def main():
    with open("plan.json", encoding="utf-8") as f:
        plan=json.load(f)
    issues=checkvpcrange(plan)
    issues += checksubnets(plan)
    if not issues:
        print("no problem found")
    for level, message in issues:
        print(level, "-", message)

main()