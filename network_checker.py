import ipaddress
import json
ERROR="ERROR"
WARNING="WARNING"
MINPREFIX=16
MAXPREFIX=28
WORLD=["0.0.0.0/0", "::/0"]
RISKYPORTS={22:"SSH", 3389:"RDP", 3306:"MySQL", 5432:"PostgreSQL"}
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
def checkrouting(plan):
    """Check internet gateways and route tables."""
    issues = []
    igws = plan.get("internet_gateways", [])

    if len(igws) > 1:
        issues.append((ERROR, f"{len(igws)} internet gateways are attached. A VPC can only have one"))
    goes_to_internet = {}  # table name -> True or False
    for table in plan.get("routetables", []):
        table_name = table.get("name", "(no name)")
        has_internet_route = False
        for route in table.get("routes", []):
            destination = route.get("destination", "")
            target = route.get("target", "")

            if target != "local" and target not in igws:
                issues.append((ERROR, f"Route table '{table_name}' sends {destination} to '{target}', which does not exist"))

            if destination == "0.0.0.0/0" and target in igws:
                has_internet_route = True

        goes_to_internet[table_name] = has_internet_route
    for subnet in plan.get("subnets", []):
        name = subnet.get("name", "(no name)")
        is_public = subnet.get("public", False)
        table_name = subnet.get("route_table")

        if is_public and not igws:
            issues.append((ERROR, f"Subnet '{name}' is public but there is no internet gateway"))

        if table_name is None:
            issues.append((WARNING, f"Subnet '{name}' has no route table, so its internet access cannot be checked"))
            continue

        if table_name not in goes_to_internet:
            issues.append((ERROR, f"Subnet '{name}' uses route table '{table_name}', which is not in the plan"))
            continue

        if is_public and not goes_to_internet[table_name]:
            issues.append((ERROR, f"Subnet '{name}' is public but route table '{table_name}' has no route to an internet gateway"))

        if not is_public and goes_to_internet[table_name]:
            issues.append((ERROR, f"Subnet '{name}' is private but route table '{table_name}' sends traffic to an internet gateway"))

    return issues
def checksecuritygroups(plan):
    """Check the inbound rules of every security group."""
    issues=[]
    groups=plan.get("securitygroups", [])
    groupnames=[group.get("name") for group in groups]
    seennames=set()
    for group in groups:
        groupname=group.get("name", "(no name)")
        if groupname in seennames:
            issues.append((ERROR, f"two security groups share the same name '{groupname}'"))
        seennames.add(groupname)
        seenrules=set()
        allowsping=False
        for rule in group.get("inbound", []):
            protocol=str(rule.get("protocol", "tcp")).lower()
            port=rule.get("port")
            source=rule.get("source", "")
            rulekey=(protocol, port, source)
            if rulekey in seenrules:
                issues.append((WARNING, f"security group {groupname} has the same rule twice ({protocol}, port {port}, from {source})"))
            seenrules.add(rulekey)
            if protocol in ("icmp", "all"):
                allowsping=True
            fromworld=source in WORLD 
            if not fromworld and source not in groupnames:
                net, error=parsenetwork(source)
                if net is None:
                    issues.append((ERROR, f"security group {groupname} has an invalid rule from source {source}: {error}"))
                    continue
            if fromworld and protocol =="all":
                    issues.append((ERROR, f"security group {groupname} allows all traffic from the whole internet"))
            elif fromworld and protocol =="tcp" and port in RISKYPORTS:
                    issues.append((ERROR, f"security group {groupname} opens {RISKYPORTS[port]} (port {port}) to the whole internet"))
        if not allowsping:
            issues.append((WARNING, f"security group {groupname} has no icmp rule so ping will fail"))
    return issues
def main():
    with open("plan.json", encoding="utf-8") as f:
        plan=json.load(f)
    issues=checkvpcrange(plan)
    issues += checksubnets(plan)
    issues += checkrouting(plan)
    issues += checksecuritygroups(plan)
    if not issues:
        print("no problem found")
    for level, message in issues:
        print(level, "-", message)

main()