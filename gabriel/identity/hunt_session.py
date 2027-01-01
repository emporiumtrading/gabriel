"""Bounded, provider-free investigation of aggregate Splunk Search results."""
from datetime import datetime, timezone
from hashlib import sha256
from uuid import UUID, uuid4, uuid5
from gabriel.identity import grounded_skills, hunt_challenges, hunt_followup as follow
import json
import re
import sys

from gabriel.identity import hunt_pivots as pivots, hunt_reasoning
from gabriel.identity.local_investigation import interpret, coordinate, ROLES, TRANSFER

# Never interpolate source text, search history, or model output. The only pivot
# parameters are a strict host token, integer times and locally derived digests.
BASE = "index=* earliest=0 latest=now"
LIMIT = 8
# Prefer declared schema fields. Shape-only matches are leads, never definitive
# event semantics. No raw command lines, messages or file contents are returned.
FIELDS = (
    ' | eval device=coalesce(Computer,ComputerName,host,"unknown"), '
    'actor=coalesce(User,TargetUserName,SubjectUserName,Account_Name,user,Account_Name,"unknown"), '
    'kind=coalesce(EventCode,EventID,event_id,"unknown"), '
    'stream=coalesce(Channel,Provider_Name,ProviderName,LogName,SourceName,sourcetype,"unknown")'
)
SIGNALS = (
    ' | eval family=lower(stream." ".coalesce(source,"")), signal=case('
    'kind=1102 AND match(family,"security"),"audit_clear",'
    'in(kind,4720,4728,4732,4756) AND isnotnull(TargetUserName),"account_change",'
    'kind=4625 AND (isnotnull(LogonType) OR match(family,"security")),"failed_login",'
    'kind=4624 AND (isnotnull(LogonType) OR match(family,"security")),"login",'
    'kind=4648 AND isnotnull(TargetUserName),"explicit_auth",'
    'isnotnull(DestinationIp) AND isnotnull(DestinationPort),"network",'
    'isnotnull(QueryName),"dns",isnotnull(TargetFilename),"file",'
    'isnotnull(TargetObject),"registry",'
    'isnotnull(CommandLine) AND isnotnull(Image) AND (like(lower(CommandLine),"%encodedcommand%") OR like(lower(Image),"%temp%") OR like(lower(CommandLine),"%http%")),"process_review",'
    'isnotnull(ParentImage) OR (kind=1 AND match(family,"sysmon")),"process",'
    'isnotnull(TargetImage) AND isnotnull(SourceImage),"process_access",true(),"other")'
)
PROGRAM = r' | eval program=mvindex(split(replace(coalesce(Image,ProcessName,process_name,"unknown"),"\\\\","/"),"/"),-1)'
PARENT = r' | eval parent=mvindex(split(replace(coalesce(ParentImage,"unknown"),"\\\\","/"),"/"),-1)'
SUMMARY = "count min(_time) as starttime max(_time) as endtime"
ROLL = " | eval starttime=floor(starttime), endtime=ceil(endtime)"
SAFE_HOST = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}")
RANK = {
    "audit_clear": 10,
    "process_review": 9,
    "explicit_auth": 7,
    "registry": 2,
    "process_access": 2,
    "account_change": 6,
    "failed_login": 5,
    "process": 4,
    "network": 3,
    "file": 2,
    "dns": 1,
    "login": 1,
    "other": 0,
}
HYPOTHESES = {
    "process_review": "Process fields show a temporary location, URL or encoded command. Test updater and administrative explanations against lineage and network observations.",
    "explicit_auth": "An explicit credential-use event may be routine administration. Check timing, account scope and related hosts.",
    "registry": "A registry operation may reflect installation or persistence. Verify the source process.",
    "process_access": "Cross-process access may be a monitoring tool. Check provenance before escalation.",
    "audit_clear": "An audit gap may conceal activity. Check surrounding events and authorized maintenance.",
    "account_change": "Account changes may precede unusual access. Compare actors, times and devices.",
    "failed_login": "Failed authentication may be followed by access. Compare identities and outcomes.",
    "process": "An unusual process may have related file or network activity. Compare time and device.",
    "network": "A network connection may be linked to an unusual process. Check nearby activity.",
    "file": "File creation may have a related process. Check source and timing.",
    "dns": "Name lookups may precede connections. Look for matching devices and times.",
    "login": "A login may be part of a broader session. Check account and device distribution.",
    "other": "Activity may cluster on a device. Verify source semantics before classification.",
}


def token(value):
    return bool(SAFE_HOST.fullmatch(value)) and value.lower() not in {
        "unknown",
        "null",
        "none",
        "redacted",
        "localhost",
    }


# Use standard visible result tables. No raw records, full command lines or message fields.
def resource_key(row):
    device, program = row["device"], row["program"]
    if not (token(device) and token(program) and hunt_challenges.program_key(row)):
        return None
    return sha256((device.lower() + "~" + program.lower()).encode()).hexdigest()


def facet(stage, marker, pivot, *, reviewed=(), arrival=None):
    if arrival is not None:
        device, at = arrival
        if (
            stage != "resources"
            or not token(device)
            or type(at) is not int
            or not 0 < at < 4102443900
        ):
            raise ValueError("invalid destination window")
    if reviewed and (
        stage != "resources"
        or len(reviewed) > LIMIT
        or any(not re.fullmatch("[a-f0-9]{64}", digest) for digest in reviewed)
    ):
        raise ValueError("invalid resource scope")
    diversity = ""
    host, when, _ = pivot
    if not token(host) or type(when) != int or not 1 <= when < 4102444800:
        raise ValueError("invalid evidence pivot")
    fields = ' | eval device=coalesce(Computer,ComputerName,host,"unknown"), actor=coalesce(User,TargetUserName,SubjectUserName,Account_Name,user,"unknown"), kind=coalesce(EventCode,EventID,"unknown")'
    # Keep account labels inside the approved case, never in a URL pivot.
    fields += r' | eval actor=if(match(actor,"^[a-zA-Z0-9_.@\\\\$-]{1,64}$"),actor,"redacted")'
    if stage == "window":
        # Context only: no process ancestry, commands, raw events or free-text pivots.
        body = (
            fields
            + ' | where device="'
            + host
            + '"'
            + PROGRAM
            + (
                ' | eval eventclass=case(isnotnull(DestinationIp),"network",isnotnull(QueryName),"dns",'
                'isnotnull(TargetFilename),"file",isnotnull(ShareName) OR isnotnull(Share_Name),"share",'
                'isnotnull(LogonType) OR isnotnull(Logon_Type),"authentication",'
                'isnotnull(TaskName) OR isnotnull(Task_Name),"task",true(),"other")'
                ' | where eventclass!="other" | eval minute=floor(_time/60)'
            )
        )
        names = "device actor program eventclass minute"
        rank = 'if(actor="unknown" OR actor="redacted",0,1)'
    elif stage == "lineage":
        body = (
            fields
            + ' | where device="'
            + host
            + '" AND (isnotnull(CommandLine) OR isnotnull(ParentImage))'
            + PROGRAM
            + PARENT
        )
        body += (
            ' | eval cmd=lower(coalesce(CommandLine,"")), pid=substr(sha256(coalesce(ProcessGuid,ProcessGUID,ProcessId,"unknown")),1,12),'
            ' hint=case(like(cmd,"%encodedcommand%"),"encoded",like(cmd,"%upload%") OR like(cmd,"%--data%") OR like(cmd,"% -t %"),"possible_upload",'
            ' like(cmd,"%http%"),"web_reference",like(cmd,"%compress%") OR like(cmd,"%.zip%") OR like(cmd,"%.7z%"),"archive_reference",'
            ' like(cmd,"%temp%") OR like(cmd,"%downloads%"),"user_directory",like(cmd,"%hidden%"),"hidden",true(),"ordinary")'
        )
        names = "device actor parent program pid hint"
        rank = 'if(hint="ordinary",0,1)'
    elif stage == "resources":
        predicate = 'device="' + host + '"'
        if arrival:
            digest = sha256(device.lower().encode()).hexdigest()
            predicate = f'({predicate} OR (sha256(lower(device))="{digest}" AND _time>{at} AND _time<={at+900}))'
        if reviewed:
            keys = ",".join('"' + digest + '"' for digest in reviewed)
            body = (
                fields
                + PROGRAM
                + ' | eval reviewpair=if(in(sha256(lower(device)."~".lower(program)),'
                + keys
                + "),1,0) | where ("
                + predicate
                + " OR reviewpair=1)"
            )
        else:
            body = fields + " | where " + predicate
        body += " AND (isnotnull(TargetFilename) OR isnotnull(QueryName) OR isnotnull(TargetObject))"
        if not reviewed:
            body += PROGRAM
        body += (
            r' | eval object=substr(replace(coalesce(TargetFilename,QueryName,TargetObject),"\\\\","/"),1,108),'
            ' category=case(isnotnull(QueryName),"dns",match(lower(object),"[.](zip|7z|rar|tar|gz)$"),"archive",'
            ' match(lower(object),"[.](exe|ps1|cmd|bat|vbs|js|dll|lnk|hta|iso)$"),"executable_or_script",'
            ' like(lower(object),"%/downloads/%"),"download_path",like(lower(object),"%/run/%"),"autorun_path",'
            ' like(lower(object),"%/users/%") AND NOT like(lower(object),"%/appdata/%"),"user_file",true(),"routine")'
        )
        names = "device actor program category object"
        rank = 'case(category="archive",5,category="download_path",4,category="user_file",3,category="executable_or_script",2,category="dns",1,true(),0)'
        if reviewed:
            # Reserve the first rank for each observed pair/category before
            # repeated objects. Keep the anchor as a source of other leads.
            diversity = " | streamstats count as slot by device program category"
            rank = "if(reviewpair=1,if(slot=1,20,10),0)+" + rank
        if arrival:
            # Keep one group per device and category ahead of repeated objects.
            diversity += " | streamstats count as firstcategory by device category"
            rank = "if(firstcategory=1,30,0)+" + rank
    elif stage == "access":
        body = fields + (
            " | eval LogonType=coalesce(LogonType,Logon_Type), ShareName=coalesce(ShareName,Share_Name), TargetServerName=coalesce(TargetServerName,Target_Server_Name), TaskName=coalesce(TaskName,Task_Name)"
            " | where isnotnull(LogonType) OR isnotnull(ShareName) OR isnotnull(TargetServerName) OR isnotnull(TaskName)"
            ' | eval sourcehost=coalesce(IpAddress,SourceNetworkAddress,Source_Network_Address,WorkstationName,Workstation_Name,"unknown"),'
            " destination=coalesce(ShareName,TargetServerName,TaskName,device),"
            ' access=case(isnotnull(ShareName),"share_event",isnotnull(TaskName),"task_event",'
            ' kind=4648,"explicit_credentials",kind=4625,"failure",kind=4624 AND in(LogonType,3,10),"remote_login",true(),"local")'
        )
        names = "device actor sourcehost destination access"
        rank = 'case(access="local",0,access="remote_login",1,true(),2)'
    elif stage == "edges":
        body = (
            fields
            + (" | where isnotnull(DestinationIp) OR isnotnull(SourceIp)")
            + PROGRAM
            + (
                ' | eval peer=coalesce(DestinationIp,"unknown"), port=coalesce(DestinationPort,"unknown"), sourcehost=coalesce(SourceIp,"unknown"), pid=substr(sha256(coalesce(ProcessGuid,ProcessGUID,ProcessId,"unknown")),1,12)'
            )
        )
        names = "device actor program peer port sourcehost pid"
        rank = 'if(device="' + host + '",1,0)'
    else:
        raise ValueError("unknown facet")
    keys = names.split() + ["count", "starttime", "endtime"]
    spl = (
        (
            f"index=* earliest={max(0,when-900)} latest={when+901}"
            if stage == "window"
            else BASE
        )
        + " | head 50000"
        + body
        + " | stats "
        + SUMMARY
        + " by "
        + names
        + (" reviewpair" if reviewed else "")
        + ROLL
        + diversity
        + " | eval priority="
        + rank
        + " | sort 50 -priority "
        + ("-count" if stage == "edges" else "+count")
        + " +starttime | table "
        + " ".join(keys)
        + " | appendpipe [ stats count as records | where records=0 | eval count=0 ] | rename count as "
        + marker
    )
    return dict(
        stage=stage,
        marker=marker,
        spl=spl,
        columns=[marker if k == "count" else k for k in keys],
        max_rows=50,
    )


# Only counts leave the source. Do not project mail content, addresses,
# URLs, request bodies or object names from this coverage check.
COVERAGE_FIELDS = {
    "mailrows": "isnotnull(coalesce(MessageId,InternetMessageId,message_id)) AND isnotnull(coalesce(RecipientAddress,recipient))",
    "webrows": "isnotnull(coalesce(http_method,HttpMethod,cs_method)) AND isnotnull(coalesce(url,uri_path,cs_uri_stem))",
    "zonerows": 'like(lower(coalesce(TargetFilename,"")),"%:zone.identifier")',
    "auditrows": "in(kind,4663,5145) AND isnotnull(coalesce(ObjectName,RelativeTargetName))",
    "outrows": "tonumber(coalesce(bytes_out,BytesSent,sent_bytes))>0 AND isnotnull(coalesce(DestinationIp,dest_ip,dest))",
}


def query(stage, marker, pivot=None, *, legacy_inventory=False, legacy_sample=False):
    if not re.fullmatch("g[a-f0-9]{10}", marker):
        raise ValueError("invalid result marker")
    if stage in {"access", "edges", "resources", "lineage", "window"}:
        return facet(stage, marker, pivot)
    base = BASE
    if stage == "inventory":
        if legacy_inventory:
            body = FIELDS + " | stats " + SUMMARY + " by stream device"
            columns = "stream device count starttime endtime"
        else:
            flags = ", ".join(
                f"{name}=if({test},1,0)" for name, test in COVERAGE_FIELDS.items()
            )
            measures = " ".join(f"sum({name}) as {name}" for name in COVERAGE_FIELDS)
            body = (
                FIELDS
                + " | eval "
                + flags
                + " | stats "
                + SUMMARY
                + " "
                + measures
                + " by stream device"
            )
            columns = (
                "stream device "
                + " ".join(COVERAGE_FIELDS)
                + " count starttime endtime"
            )
    elif stage == "signals":
        body = (
            FIELDS
            + SIGNALS
            + PROGRAM
            + " | stats "
            + SUMMARY
            + " by stream device signal kind program"
        )
        columns = "stream device signal kind program count starttime endtime"
    elif stage in {"timeline", "entities", "connections", "processes", "identity"}:
        host, when, actor = pivot
        if not token(host) or type(when) != int or not 1 <= when < 4102444800:
            raise ValueError("untrusted pivot")
        if stage == "identity":
            if not re.fullmatch("[a-f0-9]{64}", actor):
                raise ValueError("invalid actor pivot")
            body = (
                FIELDS
                + ' | where sha256(actor)="'
                + actor
                + '"'
                + SIGNALS
                + " | stats "
                + SUMMARY
                + " by device signal"
            )
            columns = "device signal count starttime endtime"
        else:
            if stage == "timeline":
                base = f"index=* earliest={max(0,when-1800)} latest={when+1801}"
            body = FIELDS + ' | where device="' + host + '"' + SIGNALS
            if stage == "entities":
                body += (
                    ' | eval principal=if(actor="unknown","unknown",sha256(actor)) | stats '
                    + SUMMARY
                    + " by principal signal"
                )
                columns = "principal signal count starttime endtime"
            elif stage == "timeline":
                body += (
                    PROGRAM + " | stats " + SUMMARY + " by signal kind stream program"
                )
                columns = "signal kind stream program count starttime endtime"
            elif stage == "connections":
                body = (
                    FIELDS
                    + " | where isnotnull(DestinationIp) AND isnotnull(DestinationPort)"
                    + PROGRAM
                    + (
                        ' | eval peer=DestinationIp, port=DestinationPort, direction=coalesce(Initiated,"unknown") | stats '
                        + SUMMARY
                        + " by device program peer port direction"
                    )
                )
                columns = "device program peer port direction count starttime endtime"
            else:
                body = (
                    FIELDS
                    + " | where isnotnull(ParentImage) OR isnotnull(CommandLine)"
                    + PROGRAM
                    + PARENT
                    + (
                        ' | eval hint=case(like(lower(CommandLine),"%encodedcommand%"),"encoded",like(lower(CommandLine),"%http%"),"url",like(lower(Image),"%temp%"),"temp",true(),"ordinary"),principal=substr(sha256(actor),1,12) | stats '
                        + SUMMARY
                        + " by device principal parent program hint"
                    )
                )
                columns = "device principal parent program hint count starttime endtime"
    else:
        raise ValueError("unsupported query")
    body = " | head 50000" + body
    if stage == "inventory" and not legacy_inventory:
        sort = (
            " | eval priority="
            + "+".join(COVERAGE_FIELDS)
            + " | sort 50 -priority -count +stream +device"
        )
    elif stage in {"signals", "entities"}:
        sort = (
            " | eval priority=case("
            + ",".join('signal="' + k + '",' + str(v) for k, v in RANK.items())
            + ",true(),0) | sort 8 -priority -count"
        )
    elif stage == "timeline":
        sort = " | sort 8 +starttime"
    elif stage == "processes":
        sort = ' | eval priority=if(hint="ordinary",0,1) | sort 8 -priority +count +starttime'
    elif stage == "connections":
        sort = ' | eval priority=if(cidrmatch("10.0.0.0/8",peer) OR cidrmatch("192.168.0.0/16",peer) OR cidrmatch("172.16.0.0/12",peer) OR cidrmatch("127.0.0.0/8",peer),0,1) | sort 8 -priority +count +starttime'
    else:
        sort = " | sort 8 -count"
    expanded = stage in {"signals", "connections"} and not legacy_sample
    if expanded:
        # Represent different classes and programs before repeated groups.
        # All priorities remain internal to the search and out of projected rows.
        if stage == "signals":
            sort = sort.split(" | sort 8")[0] + (
                " | sort 50000 +count +starttime +device +program +kind +stream"
                " | streamstats count as slot by device signal"
                " | sort 50 +slot -priority +count +starttime +device +program +kind +stream"
            )
        else:
            sort = sort.split(" | sort 8")[0] + (
                " | sort 50000 -priority +count +starttime +device +program +peer +port +direction"
                " | streamstats count as slot by device program"
                " | sort 50 -priority +slot +count +starttime +device +program +peer +port +direction"
            )
    names = columns.split()
    # Bind the displayed table to this dispatch, including zero-result searches.
    spl = (
        base
        + body
        + ROLL
        + sort
        + " | table "
        + columns
        + " | appendpipe [ stats count as records | where records=0 | eval count=0 ] | rename count as "
        + marker
    )
    return dict(
        stage=stage,
        marker=marker,
        spl=spl,
        columns=[marker if k == "count" else k for k in names],
        max_rows=50
        if expanded or (stage == "inventory" and not legacy_inventory)
        else LIMIT,
    )


def parse(plan, table):
    # Some renderers retain the appendpipe counter only on the empty branch.
    empty = ["0" if c == plan["marker"] else "" for c in plan["columns"]]
    if table == [plan["columns"] + ["records"], empty + ["0"]]:
        return []
    if (
        not isinstance(table, list)
        or not 2 <= len(table) <= plan.get("max_rows", LIMIT) + 1
        or table[0] != plan["columns"]
    ):
        raise ValueError("missing, stale or unexpected result table")
    rows = []
    for line in table[1:]:
        if (
            not isinstance(line, list)
            or len(line) != len(table[0])
            or not all(
                type(x) is str and len(x) <= 160 and x.isprintable() for x in line
            )
        ):
            raise ValueError("unexpected result cell")
        row = dict(zip(table[0], line))
        n = row.pop(plan["marker"])
        if n == "0" and len(table) == 2 and not any(row.values()):
            return []
        if not re.fullmatch(r"[1-9][0-9]{0,4}", n) or int(n) > 50000:
            raise ValueError("invalid count")
        row["count"] = int(n)
        for field in COVERAGE_FIELDS.keys() & row.keys():
            if not re.fullmatch("0|[1-9][0-9]{0,4}", row[field]) or int(
                row[field]
            ) > int(n):
                raise ValueError("invalid coverage count")
            row[field] = int(row[field])
        for key in ("starttime", "endtime"):
            if not re.fullmatch(r"[0-9]{1,10}", row[key]):
                raise ValueError("invalid timestamp")
            row[key] = int(row[key])
        if not 0 < row["starttime"] <= row["endtime"] < 4102444800:
            raise ValueError("invalid interval")
        if "signal" in row and row["signal"] not in RANK:
            raise ValueError("invalid category")
        rows.append(row)
    if plan["stage"] in {"signals", "connections"} and plan.get("max_rows") == 50:
        dimensions = [
            field
            for field in plan["columns"]
            if field not in {plan["marker"], "starttime", "endtime"}
        ]
        if sum(r["count"] for r in rows) > 50000 or len(
            {tuple(r[field] for field in dimensions) for r in rows}
        ) != len(rows):
            raise ValueError("invalid sample groups")
    if plan["stage"] == "inventory" and "outrows" in plan["columns"]:
        if (
            len({(r["stream"], r["device"]) for r in rows}) != len(rows)
            or sum(r["count"] for r in rows) > 50000
        ):
            raise ValueError("invalid inventory groups")
    return rows


class Hunt:
    def __init__(self, blocked=(), *, adaptive=False, open_review=False):
        self.open_review = open_review
        self.adaptive = adaptive
        self.windows = []
        self.follow_checks = []
        self.checked_edges = set()
        self.checked_flows = set()
        self.focus = {}
        self.focus_size = 0
        self.focus_history = []
        self.live_handoffs = []
        self.check_sources = {}
        self.follow_requests = []
        self.matched_context = set()
        self.blocked = frozenset(blocked)
        self.case = str(uuid4())
        self.receipts = []
        self.pending = None
        self.hypothesis = None
        self.pivot = None
        self.queue = ["inventory"]
        self.samples = []
        self.requests = []
        self.resource_request = None
        self.arrival = None
        self.share_option = None
        self.network_pivot = None
        self.gaps = []
        self.closed = False
        self.interrupted = False

    def destination_window(self):
        access = next((r for r in self.receipts if r["stage"] == "access"), None)
        if not access:
            return None
        cutoff = datetime.fromisoformat(access["at"].replace("Z", "+00:00")).timestamp()
        for origin, login in pivots.named_destinations(access["rows"]):
            device, at = login["device"], login["endtime"]
            if (
                token(origin["device"])
                and token(device)
                and device.lower() != self.pivot[0].lower()
                and login["starttime"] == at
                and at <= cutoff
                and at < 4102443900
            ):
                return (device, at)
        return None

    def resource_priorities(self):
        # Work only from the two independent projections. Prefer exact program
        # pairs with both file and network activity, then cover other devices.
        signals = {}
        public = set()
        for receipt in self.receipts:
            if receipt["stage"] not in {"signals", "connections"}:
                continue
            for row in receipt["rows"]:
                key = resource_key(row)
                if not key:
                    continue
                if receipt["stage"] == "connections":
                    if row["direction"].lower() in {
                        "true",
                        "1",
                        "yes",
                    } and pivots.external(row["peer"]):
                        public.add(key)
                    continue
                if row["signal"] not in {"file", "process_review"}:
                    continue
                entry = signals.setdefault(
                    key,
                    dict(device=row["device"].lower(), kinds=set(), count=row["count"]),
                )
                entry["kinds"].add(row["signal"])
                entry["count"] = min(entry["count"], row["count"])

        def priority(k):
            kinds = signals[k]["kinds"]
            return (
                not ("file" in kinds and k in public),
                "process_review" not in kinds,
                k not in public,
                signals[k]["count"],
                k,
            )

        candidates = sorted(signals, key=priority)
        devices = {}
        for key in candidates:
            devices.setdefault(signals[key]["device"], key)
        return list(dict.fromkeys([*devices.values(), *candidates, *sorted(public)]))[
            :LIMIT
        ]

    def template(self, stage, marker, *, include_network=True, include_arrival=True):
        if stage.startswith(follow.PREFIX):
            offers = follow.options(self, token)
            target = offers.get(stage)
            if not target:
                raise ValueError("unavailable context")
            if stage == follow.PEER_STAGE:
                plan = follow.peer_plan(target, marker, PROGRAM)
            elif stage == follow.FLOW_STAGE:
                plan = follow.flow_plan(target, marker)
            else:
                pivot = (target["device"], target["at"], "")
                plan = query("window", marker, pivot)
                plan.update(stage=stage, target=target, request=target["request"])
            if self.open_review:
                plan["sources"] = follow.sources(offers)
            return plan
        if stage == "resources":
            pairs = sorted(
                {
                    key
                    for receipt in self.receipts
                    if receipt["stage"] == "signals"
                    for row in receipt["rows"]
                    if row["signal"] == "process_review"
                    if (key := resource_key(row))
                }
            )
            # Keep the existing scope and budget. Fill unused slots with exact
            # pairs from initiated public connections, independent of flagging.
            if include_network:
                for receipt in self.receipts:
                    if receipt["stage"] != "connections":
                        continue
                    for row in receipt["rows"]:
                        if (
                            len(pairs) < LIMIT
                            and row["direction"].lower() in {"true", "1", "yes"}
                            and pivots.external(row["peer"])
                            and (key := resource_key(row))
                            and key not in pairs
                        ):
                            pairs.append(key)
            if include_network and any(
                q["stage"] == "signals" and "streamstats count as slot" in q["query"]
                for q in self.receipts
            ):
                pairs = self.resource_priorities()
            pairs = pairs[:LIMIT]
            arrival = self.destination_window() if include_arrival else None
            plan = dict(
                facet(stage, marker, self.pivot, reviewed=pairs, arrival=arrival),
                reviewed=pairs,
                arrival=arrival,
            )
            if arrival:
                access = next(r for r in self.receipts if r["stage"] == "access")
                plan["request"] = dict(
                    sender="identity_access",
                    recipient="incident_scoping",
                    stage="resources",
                    skill="compare_access_sequences",
                    evidence=[access["ref"]],
                    question="Check for resource groups on the named destination in the 15 minutes after the remote login group. Multiple logins may share a timestamp.",
                    answer=None,
                )
            return plan
        return query(stage, marker, self.pivot)

    def ranked_options(self):
        options = follow.options(self, token)
        if not self.focus:
            return options
        # One observation can pass through several specialists. Give a cited
        # row priority once, without treating handoffs as independent votes.
        return dict(
            sorted(
                options.items(),
                key=lambda pair: not hunt_reasoning.supporting_roles(
                    self.focus, pair[1]
                ),
            )
        )

    def choices(self):
        if self.closed or self.pending:
            raise ValueError("session unavailable")
        while self.queue and self.queue[0] in self.blocked:
            self.interrupted = True
            self.gaps.append(
                "Previously denied operation excluded: " + self.queue.pop(0)
            )
        if not self.queue or (not self.open_review and len(self.receipts) >= 7):
            return list(self.ranked_options())
        if (
            self.queue[0] == "window"
            and self.share_option
            and "share_window" not in self.blocked
        ):
            return ["window", "share_window"]
        # Only independent projections with the same immutable pivot can move.
        if self.queue[:2] == ["resources", "access"] and "access" not in self.blocked:
            return self.queue[:2]
        return self.queue[:1]

    def plan(self, preferred=None):
        choices = self.choices()
        if not choices:
            return None
        if choices[0].startswith(follow.PREFIX):
            stage = choices[0] if preferred is None else preferred
            if stage not in choices:
                raise ValueError("unoffered stage")
            self.pending = self.template(stage, "g" + uuid4().hex[:10])
            return self.pending
        if preferred is not None:
            if preferred not in choices:
                raise ValueError("unoffered stage")
            if preferred == "share_window":
                self.arrival = self.share_option
                login = self.arrival[1]
                self.pivot = (login["device"], login["starttime"], "")
                self.requests[-1].update(
                    skill="check_competing_login_sources",
                    question="A named destination has a remote login and share activity under the same label. Check for distinct later activity. Equal timestamps cannot establish order.",
                )
                preferred = "window"
            self.queue.remove(preferred)
            self.queue.insert(0, preferred)
        self.pending = self.template(self.queue.pop(0), "g" + uuid4().hex[:10])
        if self.pending["stage"] == "window":
            self.pending["request"] = self.requests[-1]
        return self.pending

    def accept(self, table):
        if self.closed or not self.pending:
            raise ValueError("no outstanding query")
        plan = self.pending
        rows = parse(plan, table)
        stage = plan["stage"]
        if stage == "resources":
            if any(
                r["device"] != self.pivot[0]
                and resource_key(r) not in plan.get("reviewed", [])
                and not (
                    plan.get("arrival")
                    and r["device"].lower() == plan["arrival"][0].lower()
                    and plan["arrival"][1]
                    <= r["starttime"]
                    <= r["endtime"]
                    <= plan["arrival"][1] + 900
                )
                for r in rows
            ):
                raise ValueError("resource scope mismatch")
        if stage == follow.PEER_STAGE:
            follow.check_peer_rows(plan["target"], rows)
        elif stage == follow.FLOW_STAGE:
            follow.check_flow_rows(plan, rows)
        elif stage == "window" or stage.startswith(follow.PREFIX):
            host, when = (
                self.pivot[:2]
                if stage == "window"
                else (plan["target"]["device"], plan["target"]["at"])
            )
            if any(
                r["device"] != host
                or not max(0, when - 900)
                <= r["starttime"]
                <= r["endtime"]
                <= when + 901
                or r["eventclass"]
                not in {"network", "dns", "file", "authentication", "share", "task"}
                or str(r["starttime"] // 60) != r["minute"]
                for r in rows
            ):
                raise ValueError("window mismatch")
            self.windows.append((host, when))
        self.pending = None
        now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        ref = "Q" + str(len(self.receipts) + 1)
        raw = json.dumps([plan["spl"], table], ensure_ascii=True, separators=(",", ":"))
        digest = sha256(raw.encode()).hexdigest()
        self.receipts.append(
            dict(
                ref=ref,
                stage=stage,
                at=now,
                rows=rows,
                digest=digest,
                query=plan["spl"],
            )
        )
        if not rows:
            self.gaps.append(ref + " returned no matching groups.")
        if stage == "resources":
            if plan.get("arrival"):
                device, at = plan["arrival"]
                hits = [
                    i
                    for i, r in enumerate(rows, 1)
                    if r["device"].lower() == device.lower()
                    and at < r["starttime"] <= r["endtime"] <= at + 900
                ]
                self.resource_request = dict(
                    plan["request"], answer=ref, groups=len(hits)
                )
                self.gaps.append(
                    f"{ref} · {len(hits)} strictly later resource groups on the login destination. "
                    + (
                        ", ".join(f"{ref} row {i}" for i in hits[:5]) + ". "
                        if hits
                        else ""
                    )
                    + "Time and device alone do not establish the session or file access."
                )
            requested = set(plan.get("reviewed", []))
            observed = {resource_key(row) for row in rows}
            scope = (
                f"{len(requested & observed)} of {len(requested)} prioritized device and program pairs returned resource groups."
                if requested
                else "Resource search included the anchor device."
            )
            self.gaps.append(
                f"{ref} · {scope}"
                + (
                    " Result limit reached. Additional groups may be omitted."
                    if len(rows) == 50
                    else ""
                )
            )
        if stage in {"signals", "connections"} and len(rows) == plan["max_rows"]:
            self.gaps.append(
                f"{ref} · {stage} reached its {len(rows)}-group limit. Other groups may be absent from this sample."
            )
        if stage == "inventory" and rows:
            self.queue.append("signals")
        if stage == "signals":
            valid = [r for r in rows if token(r["device"])]
            if any(r["signal"] == "other" for r in rows):
                self.gaps.append(
                    "Some rows lacked a supported schema. No numeric-only event classifications."
                )
            if valid and all(r["signal"] == "other" for r in valid):
                self.gaps.append("All returned groups are unclassified.")
            if valid:
                lead = pivots.select_lead(valid, RANK)
                self.hypothesis = dict(
                    ref=ref,
                    signal=lead["signal"],
                    device=lead["device"],
                    text=HYPOTHESES[lead["signal"]],
                )
                self.pivot = (lead["device"], lead["starttime"], "")
                self.queue.extend(["timeline", "entities"])
                if lead["signal"] in {
                    "process_review",
                    "explicit_auth",
                    "account_change",
                    "audit_clear",
                }:
                    self.queue.extend(["processes", "connections"])
                for kind, probe in [
                    ("process", "processes"),
                    ("network", "connections"),
                ]:
                    if any(
                        (
                            r["signal"] == kind
                            or (
                                kind == "process"
                                and r["signal"] in {"process_review", "process_access"}
                            )
                        )
                        for r in rows
                    ):
                        if probe not in self.queue:
                            self.queue.append(probe)
            else:
                self.gaps.append("No safe device key for a scoped pivot.")
            if (
                len(valid) > 1
                and self.hypothesis
                and self.hypothesis["signal"]
                in {
                    "process_review",
                    "audit_clear",
                    "explicit_auth",
                    "account_change",
                }
            ):
                self.queue = ["connections", "lineage", "resources", "access", "edges"]
        if stage == "connections" and self.hypothesis and "lineage" in self.queue:
            anchor = pivots.choose_anchor(rows, self.hypothesis)
            if anchor and token(anchor["device"]):
                self.pivot = (anchor["device"], anchor["starttime"], "")
                self.hypothesis["follow_up"] = (
                    "Public peer in "
                    + ref
                    + " selected "
                    + anchor["device"]
                    + " for independent checks."
                )
        if stage == "timeline":
            for kind, probe in [("process", "processes"), ("network", "connections")]:
                if probe not in self.queue and any(r["signal"] == kind for r in rows):
                    self.queue.append(probe)
        if stage == "entities":
            actor = next(
                (
                    r["principal"]
                    for r in rows
                    if re.fullmatch("[a-f0-9]{64}", r["principal"])
                ),
                None,
            )
            if actor:
                self.pivot = (*self.pivot[:2], actor)
                self.queue.insert(0, "identity")
            else:
                self.gaps.append("No usable principal for a cross-device check.")
        # Feed only typed assertions. Raw strings cannot introduce instructions or facts.
        sample = interpret(
            self.case,
            "lab",
            str(uuid4()),
            digest,
            now,
            "",
            dict(
                source_url="https://snapshot.invalid/" + stage,
                reported_page_candidates=[],
                read_only_candidate_count=0,
                read_only_candidates=[],
            ),
            dict(title="Splunk Search", headings=["Statistics"]),
        )
        if stage in {"connections", "access", "resources", "edges", "lineage"}:
            category = {
                "connections": "network",
                "access": "authentication",
                "resources": "file",
                "edges": "network",
                "lineage": "process",
            }[stage]
            for row in rows[:12]:
                if stage == "resources" and row["category"] not in {
                    "archive",
                    "executable_or_script",
                    "user_file",
                    "download_path",
                }:
                    continue
                if stage == "access" and row["access"] not in {
                    "remote_login",
                    "failure",
                    "explicit_credentials",
                }:
                    continue
                sample["facts"].append(
                    dict(
                        type="activity",
                        id=str(uuid4()),
                        entity_id=None,
                        evidence_id=sample["evidence"],
                        evidence_digest=digest,
                        event_time=now,  # receipt time, group intervals stay in the chronology
                        data=dict(
                            category=category, count=row["count"], outcome="observed"
                        ),
                    )
                )
        if stage == "signals":
            # Collapse counts by typed class for the 128-fact specialist budget.
            # Keep the full rows for device, time and label comparisons.
            typed = rows
            if len(rows) > LIMIT:
                totals = {}
                for item in rows:
                    key = item["signal"]
                    totals[key] = totals.get(key, 0) + item["count"]
                typed = [dict(signal=k, count=v) for k, v in totals.items()]
            for row in typed:
                category = {
                    "failed_login": "authentication",
                    "login": "authentication",
                    "explicit_auth": "authentication",
                    "process_review": "process",
                    "process_access": "process",
                    "dns": "network",
                    "process": "process",
                    "network": "network",
                    "file": "file",
                }.get(row["signal"])
                if not category:
                    continue
                sample["facts"].append(
                    dict(
                        type="activity",
                        id=str(uuid4()),
                        entity_id=None,
                        evidence_id=sample["evidence"],
                        evidence_digest=digest,
                        event_time=now,
                        data=dict(
                            category=category,
                            count=row["count"],
                            outcome={"login": "success", "failed_login": "failure"}.get(
                                row["signal"], "observed"
                            ),
                        ),
                    )
                )
        if stage.startswith(follow.PREFIX):
            target = plan["target"]
            if stage == follow.PEER_STAGE:
                check = follow.peer_result(target, rows, ref)
                self.checked_edges.add(target["path"][-2])
            elif stage == follow.FLOW_STAGE:
                check = follow.flow_result(target, rows, ref)
                self.checked_flows.add(target["key"])
            else:
                check = follow.compare(target, rows, ref, self.matched_context)
            if self.focus and len(self.receipts) > self.focus_size:
                reviewers = hunt_reasoning.supporting_roles(self.focus, target)
                if reviewers:
                    self.focus_history.append(
                        dict(ref=ref, recipient=target["role"], reviewers=reviewers)
                    )
            if "sources" in plan:
                self.check_sources[ref] = plan["sources"]
            self.follow_checks.append(check)
            self.follow_requests.append(
                dict(plan["request"], answer=ref, groups=len(rows))
            )
            if len(rows) == 50:
                self.gaps.append(f"{ref} · The follow-up reached the 50-group limit.")
            if not self.open_review and len(self.receipts) >= follow.MAX_SEARCHES:
                self.gaps.append(
                    "Follow-up search budget reached. Further questions may remain."
                )
            elif (
                not self.open_review
                and len(self.follow_checks) >= 2
                and not any(
                    c["metrics"]["new_matches"] for c in self.follow_checks[-2:]
                )
            ):
                self.gaps.append(
                    "Stopped after two consecutive follow-ups without a new label match."
                )
        if stage == "window":
            self.requests[-1].update(answer=ref, groups=len(rows))
        if stage == "window" or (
            stage.startswith(follow.PREFIX) and stage not in {follow.PEER_STAGE, follow.FLOW_STAGE}
        ):
            for r in rows[:12]:
                kind = {
                    "network": "network",
                    "dns": "network",
                    "file": "file",
                    "authentication": "authentication",
                }.get(r["eventclass"])
                if kind:
                    sample["facts"].append(
                        dict(
                            type="activity",
                            id=str(uuid4()),
                            entity_id=None,
                            evidence_id=sample["evidence"],
                            evidence_digest=digest,
                            event_time=now,
                            data=dict(
                                category=kind, count=r["count"], outcome="observed"
                            ),
                        )
                    )
        self.add_context_facts(sample, stage, rows, digest)
        self.samples.append(sample)
        if stage == "edges" and (self.open_review or len(self.receipts) < 7) and self.hypothesis:
            self.request_context()

    def add_context_facts(self, sample, stage, rows, digest):
        def stamp(seconds):
            return (
                datetime.fromtimestamp(seconds, timezone.utc)
                .isoformat()
                .replace("+00:00", "Z")
            )

        def alias(kind, value):
            return str(uuid5(UUID(self.case), kind + "/" + value.lower()))

        def add(kind, entity, when, **data):
            sample["facts"].append(
                dict(
                    type=kind,
                    id=str(uuid4()),
                    entity_id=entity,
                    evidence_id=sample["evidence"],
                    evidence_digest=digest,
                    event_time=when,
                    data=data,
                )
            )

        # First/last records are observations only. Never infer health, continuous
        # coverage, a logon identity, or clock calibration from an aggregate.
        for row in rows[:8]:
            if (
                not token(row.get("device", ""))
                or row["endtime"]
                > datetime.fromisoformat(
                    sample["when"].replace("Z", "+00:00")
                ).timestamp()
            ):
                continue
            start, end = stamp(row["starttime"]), stamp(row["endtime"])
            device = alias("device", row["device"])
            if (
                stage == "inventory"
                and row["starttime"] < row["endtime"]
                and row["stream"].lower() not in {"unknown", "", "-"}
            ):
                add(
                    "source_coverage",
                    alias("stream", device + "/" + row["stream"]),
                    end,
                    window_start=start,
                    state="available",
                    source_kind="unknown",
                )
            if stage in {"signals", "connections"}:
                add(
                    "timeline_event",
                    device,
                    start,
                    offset_status="unknown",
                    clock_offset_ms=None,
                    uncertainty_ms=None,
                )
            # Edge sources can be remote. Never bind them to the observer.

    def correlate(self):
        # Use source times only. Never correlate receipt ingestion timestamps.
        facts = []
        refs = []
        for sample, q in zip(self.samples, self.receipts):
            if q["stage"] not in {
                "connections",
                "resources",
                "edges",
                "window",
                "access",
            }:
                continue
            for r in q["rows"][:12]:
                if not token(r["device"]):
                    continue
                source_time = datetime.fromtimestamp(r["starttime"], timezone.utc)
                if source_time > datetime.fromisoformat(
                    sample["when"].replace("Z", "+00:00")
                ):
                    continue
                category = {"connections": "network", "edges": "network"}.get(
                    q["stage"]
                )
                if q["stage"] == "resources" and r["category"] in {
                    "archive",
                    "executable_or_script",
                    "download_path",
                    "user_file",
                }:
                    category = "file"
                if q["stage"] == "access" and r["access"] in {
                    "remote_login",
                    "explicit_credentials",
                    "failure",
                }:
                    category = "authentication"
                if q["stage"] == "window":
                    category = {
                        "network": "network",
                        "file": "file",
                        "authentication": "authentication",
                        "dns": "network",
                    }.get(r["eventclass"])
                if not category:
                    continue
                facts.append(
                    dict(
                        type="activity",
                        id=str(uuid4()),
                        entity_id=str(uuid5(UUID(self.case), r["device"].lower())),
                        evidence_id=sample["evidence"],
                        evidence_digest=q["digest"],
                        event_time=source_time.isoformat().replace("+00:00", "Z"),
                        data=dict(
                            category=category, count=r["count"], outcome="observed"
                        ),
                    )
                )
                refs.append(q["ref"])
        if not facts:
            return None
        doc = dict(
            version="specialist-facts-v1",
            case_id=self.case,
            as_of=self.samples[-1]["when"],
            facts=facts,
        )
        result = grounded_skills.evaluate("correlate_system_events", doc)
        return dict(
            name=result["skill"],
            evidence=list(dict.fromkeys(refs)),
            pairs=result["reported_cross_source_five_minute_pair_count"],
            aliases=result["distinct_entity_alias_count"],
            sampled_groups=len(facts),
        )

    def request_context(self):
        groups = {q["stage"]: q for q in self.receipts}
        review = coordinate(self.case, self.samples)
        checks = pivots.role_review(groups, review)
        identity = checks.get("identity_access", {})
        if any(
            run["name"] == "compare_access_sequences"
            and run["executed"]
            and run["metrics"]["named_destination_pairs"]
            for run in identity.get("additional_skills", [])
        ):
            for origin, destination in pivots.named_destinations(
                groups["access"]["rows"]
            ):
                when = destination["starttime"]
                if (
                    not token(origin["device"])
                    or not token(destination["device"])
                    or when
                    > datetime.fromisoformat(
                        groups["access"]["at"].replace("Z", "+00:00")
                    ).timestamp()
                ):
                    continue
                self.arrival = (origin, destination)
                self.network_pivot = self.pivot
                self.pivot = (destination["device"], when, "")
                self.requests.append(
                    dict(
                        sender="identity_access",
                        recipient="incident_scoping",
                        evidence=[groups["access"]["ref"]],
                        skill="compare_access_sequences",
                        stage="window",
                        question="A credential event named a different device with a subsequent remote login under the same label. Check for distinct activity on that device in the following 15 minutes.",
                        answer=None,
                    )
                )
                # A second destination may have stronger context. Offer one
                # alternative for the same final query budget, never both.
                for login, origins, shares in pivots.arrival_context(
                    groups["access"]["rows"]
                ):
                    if (
                        not shares
                        or not token(login["device"])
                        or login["device"].lower() == destination["device"].lower()
                    ):
                        continue
                    if (
                        login["starttime"]
                        > datetime.fromisoformat(
                            groups["access"]["at"].replace("Z", "+00:00")
                        ).timestamp()
                    ):
                        continue
                    candidates = [r for r in origins if token(r["device"])]
                    if len({r["device"].lower() for r in candidates}) == 1 and len(
                        candidates
                    ) == len(origins):
                        self.share_option = (
                            max(candidates, key=lambda r: r["endtime"]),
                            login,
                        )
                        break
                self.queue.append("window")
                return
        self.request_network_context(groups, checks)

    def request_network_context(self, groups, checks):
        hunter = checks.get("threat_hunting")
        if (
            not self.hypothesis.get("follow_up")
            or not hunter
            or not hunter["skill"]["executed"]
            or "edges" not in groups
        ):
            return
        if groups["edges"]["ref"] not in hunter["evidence"]:
            return
        scoped = self.correlate()
        if not scoped or not scoped["pairs"]:
            return
        host, when, _ = self.pivot
        # The request must refer to the same anchored device and network tuple.
        if not any(
            c["device"] == host
            and c["starttime"] == when
            and pivots.external(c["peer"])
            and all(c[k] == e[k] for k in ("device", "program", "peer", "port"))
            and when <= e["starttime"] <= min(when + 300, c["endtime"])
            and e["actor"].lower() in {"unknown", "redacted", "-", ""}
            for c in groups["connections"]["rows"][:12]
            for e in groups["edges"]["rows"][:12]
        ):
            return
        self.requests.append(
            dict(
                sender="threat_hunting",
                recipient="incident_scoping",
                evidence=hunter["evidence"],
                skill=scoped["name"],
                stage="window",
                question="Account unresolved. Check nearby activity on the same device within 15 minutes of the first connection.",
                answer=None,
            )
        )
        self.queue.append("window")

    def team_review(self):
        """Keep specialist packets bounded without discarding older receipts."""
        from gabriel.identity.specialist_analysis import canonical

        batches = []
        chunk = []
        size = count = 0
        for sample in self.samples:
            facts = sample["facts"]
            weight = len(canonical(facts))
            # Reserve space for the document envelope. A sample stays atomic.
            if chunk and (
                len(chunk) >= 32 or count + len(facts) > 128 or size + weight > 65000
            ):
                batches.append(chunk)
                chunk = []
                size = count = 0
            chunk.append(sample)
            size += weight
            count += len(facts)
        if chunk:
            batches.append(chunk)
        review = coordinate(self.case, batches[0])
        for batch in batches[1:]:
            part = coordinate(self.case, batch)
            for role, item in part["roles"].items():
                original = review["roles"][role]
                if item["state"] == "abstained":
                    continue
                if original["state"] == "abstained":
                    review["roles"][role] = item
                    continue
                original["additional_skills"].extend(
                    run
                    for run in [item["skill"], *item["additional_skills"]]
                    if run["executed"]
                )
                original["evidence"] = list(
                    dict.fromkeys(original["evidence"] + item["evidence"])
                )
                if item["priority"] == "urgent_review":
                    original["priority"] = "urgent_review"
                if item["finding"] != original["finding"]:
                    original["finding"] += " Further sample: " + item["finding"]
        if len(batches) > 1:
            self.gaps.append(
                f"Specialists evaluated {len(batches)} separate evidence batches. Counts can overlap. "
                "The ordered activity comparison uses all verified windows across batch boundaries."
            )
        return review

    def report(self):
        from gabriel.identity import adaptive_skills
        self.closed = True
        if not self.samples:
            return dict(status="incomplete", receipts=[], roles={}, gaps=self.gaps)
        review = self.team_review()
        lookup = {s["evidence"]: q["ref"] for s, q in zip(self.samples, self.receipts)}
        for role in review["roles"].values():
            for skill in [role["skill"], *role["additional_skills"]]:
                skill["evidence"] = [lookup[k] for k in skill["evidence"]]
            role["evidence"] = [lookup[k] for k in role["evidence"]]
            role.pop("peer_review", None)
        from gabriel.identity.hunt_questions import reviews
        questions = reviews(self.case, self.receipts, self.samples, token)
        review["roles"]["threat_hunting"]["additional_skills"].extend(questions)
        review["catalog"] = adaptive_skills.coverage(review["roles"])
        review["catalog"]["hypotheses"] = [run["name"] for run in questions]
        for item in review["exchanges"]:
            item["evidence"] = [lookup[k] for k in item["evidence"]]
        assert set(review["roles"]) == set(ROLES) == set(TRANSFER)
        groups = {
            (
                q["stage"] + "_" + q["ref"]
                if q["stage"].startswith(follow.PREFIX)
                else q["stage"]
            ): q
            for q in self.receipts
        }
        checks = pivots.role_review(groups, review)
        challenges = list(hunt_challenges.analyze(groups, pivots.external))
        coverage = pivots.field_coverage(groups.get("inventory"))
        if coverage:
            challenges.append(coverage)
        if "access" in groups and (
            comparison := pivots.access_challenge(groups["access"])
        ):
            challenges.append(comparison)
        if attribution := pivots.arrival_resources(groups):
            challenges.append(attribution)
        if observer_check := pivots.login_observers(groups):
            challenges.append(observer_check)
        if sequence := hunt_challenges.context_sequence(self.receipts):
            challenges.append(sequence)
        challenges.extend(self.follow_checks)
        challenges.extend(follow.reuse_context(self, token))
        for check in challenges:
            role = review["roles"][check["role"]]
            role["additional_skills"].append(
                dict(
                    name=check["name"],
                    executed=True,
                    status="local_aggregate_comparison",
                    metrics=check["metrics"],
                    evidence=check["evidence"],
                )
            )
            if role["state"] == "abstained":
                role.update(
                    state="bounded_rule_review",
                    priority="review",
                    confidence="unqualified",
                    finding=check["finding"],
                    challenge=check["challenge"],
                )
            else:
                role["finding"] += " " + check["finding"]
                role["challenge"] += " " + check["challenge"]
            role["evidence"] = list(dict.fromkeys(role["evidence"] + check["evidence"]))
        from gabriel.identity.specialist_team import peer_reviews
        peer_reviews(review["roles"])
        review["exchanges"] = list(
            hunt_challenges.handoffs(review["roles"], TRANSFER, challenges)
        )
        timeline = groups.get("timeline", {}).get("rows", [])
        identity = groups.get("identity", {}).get("rows", [])
        devices = sorted({r["device"] for r in identity})
        observations = []
        if coverage:
            observations.append(
                groups["inventory"]["ref"] + " · " + coverage["finding"]
            )
        for role in review["roles"].values():
            for run in role["additional_skills"]:
                m = run["metrics"]
                prefix = ", ".join(run["evidence"]) + " · "
                if (
                    run["name"] == "normalize_incident_timeline"
                    and m["unordered_report_count"]
                ):
                    observations.append(
                        prefix
                        + f"{m['unordered_report_count']} reported times lack verified clock offsets. The chronology shows source timestamps and cannot establish event order across systems."
                    )
                elif run["name"] == "map_source_coverage":
                    observations.append(
                        prefix
                        + f"{m['reported_source_count']} device and stream combinations have observed activity spans. Source inventory and continuous coverage are unknown."
                    )
                elif run["name"] == "reconcile_hostname_ip_history":
                    observations.append(
                        prefix
                        + f"{m['reported_relationship_count']} device and source address pair(s) appear in the sample. The address may be a remote peer. Ownership is unverified."
                    )

        if self.hypothesis:
            h = self.hypothesis
            observations.append(h["ref"] + " · " + h["device"] + " · " + h["text"])
            if timeline:
                concurrent = sorted({r["signal"] for r in timeline})
                observations.append(
                    groups["timeline"]["ref"]
                    + " · Within 30 minutes of the selected timestamp: "
                    + ", ".join(concurrent)
                    + ". Co-occurrence cannot establish causation."
                )
            if identity:
                observations.append(
                    groups["identity"]["ref"]
                    + " · One pseudonymous principal appears on "
                    + str(len(devices))
                    + " device(s). Shared services can also explain this."
                )
        for request in self.requests:
            if request["answer"]:
                groups_seen = groups["window"]["rows"]
                categories = sorted({r["eventclass"] for r in groups_seen})
                observations.append(
                    request["answer"]
                    + " · Nearby activity: "
                    + (", ".join(categories) or "no returned groups")
                    + ". Shared timing alone cannot identify the connection owner."
                )
                if self.arrival:
                    result = pivots.challenge_arrival(self.arrival, groups_seen)
                    request["verification"] = result
                    for match in result["simultaneous"]:
                        observations.append(
                            f"{request['answer']} row {match['row']} · {match['kind']} activity under the same label and device "
                            f"at the reported login second (group count {match['count']}). "
                            "This may repeat events in the access results. It cannot establish what happened after login."
                        )
                    classes = ", ".join(result["later_classes"]) or "none observed"
                    detail = (
                        f"{result['origin']} ({pivots.moment(result['explicit_time'])}) named "
                        f"{result['destination']} (remote login at {pivots.moment(result['login_time'])}). "
                        f"{result['repeated_authentication_groups']} authentication groups may repeat the original observation. "
                        f"Later activity with the same account label: {classes}. "
                        f"{result['absent_labels']} groups had no account label and {result['excluded_labels']} had excluded labels. "
                        + (
                            "Credential and login timestamps coincide. Their order is unknown. "
                            if result["tied"]
                            else ""
                        )
                        + "No shared session identifier or verified clock alignment. A separate lead from the network connection."
                    )
                    observations.append(
                        ", ".join(request["evidence"] + [request["answer"]])
                        + " · "
                        + detail
                    )
                    checks["identity_access"]["finding"] += " " + detail
                if groups_seen and "identity_access" in checks:
                    reply = checks["identity_access"]
                    review["exchanges"].append(
                        dict(
                            sender="incident_scoping",
                            recipient="identity_access",
                            status="follow-up window",
                            sender_evidence=request["evidence"],
                            recipient_evidence=reply["evidence"],
                            recipient_skills=[
                                run["name"]
                                for run in [reply["skill"], *reply["additional_skills"]]
                                if run["executed"]
                                and request["answer"] in run["evidence"]
                            ],
                            links=[],
                            finding=request["question"],
                            reply=reply["finding"] + " " + reply["challenge"],
                            evidence=list(
                                dict.fromkeys(request["evidence"] + reply["evidence"])
                            ),
                        )
                    )
        chronology = []
        for name in ("processes", "connections"):
            for row in groups.get(name, {}).get("rows", []):
                description = (
                    row["parent"] + " → " + row["program"] + " (" + row["hint"] + ")"
                    if name == "processes"
                    else row["program"] + " · " + row["peer"] + ":" + row["port"]
                )
                chronology.append(
                    dict(
                        ref=groups[name]["ref"],
                        time=row["starttime"],
                        device=row["device"],
                        description=description,
                    )
                )
        if groups.keys() & {"lineage", "resources", "access", "edges"}:
            chronology = pivots.summarize(groups)
            if self.hypothesis.get("follow_up"):
                observations.append(self.hypothesis["follow_up"])
            for k in ("threat_intelligence", "threat_hunting", "identity_access"):
                if k in checks:
                    observations.append(
                        ", ".join(checks[k]["evidence"]) + " · " + checks[k]["finding"]
                    )
        chronology.sort(key=lambda e: e["time"])
        for a in groups.get("processes", {}).get("rows", []):
            if a["hint"] == "ordinary":
                continue
            for c in groups.get("connections", {}).get("rows", []):
                if (
                    a["program"].lower() == c["program"].lower()
                    and a["device"] == c["device"]
                    and 0 <= c["starttime"] - a["starttime"] <= 600
                ):
                    observations.append(
                        groups["processes"]["ref"]
                        + " + "
                        + groups["connections"]["ref"]
                        + " · "
                        + a["device"]
                        + " · "
                        + a["program"]
                        + " has activity with "
                        + c["peer"]
                        + " within ten minutes. Same name alone does not prove process identity or transfer."
                    )
        proposed = []
        if self.open_review and not self.pending and not self.queue:
            options = self.ranked_options()
            for stage, target in options.items():
                if stage == follow.PEER_STAGE:
                    pending = follow.peer_questions(self, token)
                elif stage == follow.FLOW_STAGE:
                    pending = follow.flow_questions(self, token)
                else:
                    pending = [target]
                for t in pending:
                    item = dict(t["request"])
                    reviewers = hunt_reasoning.supporting_roles(self.focus, t)
                    if reviewers:
                        item["reviewers"] = reviewers
                    proposed.append(item)
        incomplete = bool(self.interrupted or self.pending or self.queue or proposed)
        return dict(
            disposition=hunt_challenges.disposition(challenges, incomplete=incomplete),
            proposed=proposed,
            focus_history=self.focus_history,
            check_sources=self.check_sources,
            **({"live_handoffs": self.live_handoffs} if self.live_handoffs else {}),
            requests=([self.resource_request] if self.resource_request else [])
            + self.requests
            + self.follow_requests,
            correlation=self.correlate(),
            chronology=chronology,
            challenges=challenges,
            catalog=review["catalog"],
            adaptive_skills=adaptive_skills.hunt_rules(
                self.receipts, challenges, getattr(self, "prior_count", 0)
            ),
            scope=hunt_challenges.scope(groups, pivots.external),
            status="incomplete" if incomplete else "bounded review",
            hypothesis=self.hypothesis,
            observations=observations,
            devices=devices,
            receipts=self.receipts,
            roles=review["roles"],
            exchanges=review["exchanges"],
            model_used=False,
            assessment=hunt_challenges.assessment(challenges, self.requests),
            gaps=self.gaps
            + [
                "Each search samples up to 50,000 records and returns up to 50 groups. Counts overlap across searches. Specialist timeline facts use the first eight signal and connection groups.",
                "Labels and timestamps are source assertions. Group intervals do not establish a session or an attack chain.",
                "No independent indicator feed or complete baseline. Missing results cannot establish safety.",
            ],
        )


def _restore(receipts, blocked=(), *, priorities=None, handoffs=None):
    """Reconstruct a local review only if templates and every table digest still match."""
    h = Hunt(
        blocked,
        adaptive=any(q["stage"].startswith(follow.PREFIX) for q in receipts),
    )
    if priorities is not None:
        h.focus = hunt_reasoning.restore_focus(priorities, receipts, blocked)
        h.focus_size = priorities["size"]
    for receipt in receipts:
        # A separately approved continuation can upgrade a limited review.
        # Keep earlier templates in their original mode and never downgrade.
        if receipt["stage"].startswith("follow_open_"):
            h.open_review = True
        choices = h.choices()
        if handoffs and len(h.live_handoffs) < len(handoffs):
            turn = handoffs[len(h.live_handoffs)]
            if type(turn) is not dict or set(turn) != {"size", "requests"}:
                raise ValueError("Invalid recorded handoff")
            if type(turn["size"]) is not int:
                raise ValueError("Invalid handoff size")
            if turn["size"] == len(h.receipts):
                h.live_handoffs.append(
                    restore_handoff(h, choices, receipt["stage"], turn["requests"])
                )
        preferred = receipt["stage"] if receipt["stage"] in choices else None
        if preferred == "window" and "share_window" in choices:
            login = h.share_option[1]
            candidate = (login["device"], login["starttime"], "")
            if (
                query("window", receipt["query"].split()[-1], candidate)["spl"]
                == receipt["query"]
            ):
                preferred = "share_window"
        plan = h.plan(preferred)
        if not plan or plan["stage"] != receipt["stage"]:
            raise ValueError("unexpected receipt order")
        marker = receipt["query"].split()[-1]
        # Older reports may contain the original connection window. Recognize
        # only its exact independently reconstructed template during replay.
        if (
            h.arrival
            and plan["stage"] == "window"
            and query("window", marker, h.pivot)["spl"] != receipt["query"]
        ):
            h.pivot = h.network_pivot
            h.arrival = None
            h.requests.clear()
            groups = {q["stage"]: q for q in h.receipts}
            checks = pivots.role_review(groups, coordinate(h.case, h.samples))
            h.request_network_context(groups, checks)
            if not h.requests:
                raise ValueError("query mismatch")
            h.queue.pop()
        plan = h.template(plan["stage"], marker)
        if (
            plan["stage"] in {"signals", "connections"}
            and plan["spl"] != receipt["query"]
        ):
            plan = query(plan["stage"], marker, h.pivot, legacy_sample=True)
        if plan["stage"] == "inventory" and plan["spl"] != receipt["query"]:
            plan = query("inventory", marker, legacy_inventory=True)
        if plan["stage"] == "resources" and plan["spl"] != receipt["query"]:
            plan = h.template("resources", marker, include_arrival=False)
        if plan["stage"] == "resources" and plan["spl"] != receipt["query"]:
            # Preserve the exact prior signal-only template, including its scope.
            plan = h.template(
                "resources", marker, include_network=False, include_arrival=False
            )
        if plan["stage"] == "resources" and plan["spl"] != receipt["query"]:
            # Prior receipts used only the selected device. Rebuild that exact
            # template and retain its original scope during offline verification.
            plan = query("resources", marker, h.pivot)
        if plan["spl"] != receipt["query"]:
            raise ValueError("query mismatch")
        h.pending = plan
        table = [plan["columns"]] + [
            [str(r["count" if k == marker else k]) for k in plan["columns"]]
            for r in receipt["rows"]
        ]
        if not receipt["rows"]:
            empty = ["0" if k == marker else "" for k in plan["columns"]]
            table.append(empty)
            if (
                sha256(
                    json.dumps([plan["spl"], table], separators=(",", ":")).encode()
                ).hexdigest()
                != receipt["digest"]
            ):
                table = [plan["columns"] + ["records"], empty + ["0"]]
        h.accept(table)
        actual = h.receipts[-1]
        if any(actual[k] != receipt[k] for k in ("ref", "rows", "digest")):
            raise ValueError("receipt mismatch")
        actual["at"] = receipt["at"]
    if handoffs is not None and (
        type(handoffs) is not list
        or not handoffs
        or len(h.live_handoffs) != len(handoffs)
    ):
        raise ValueError("Missing handoff checkpoint")
    return h


def replay(receipts, blocked=(), *, priorities=None, handoffs=None):
    report = _restore(
        receipts, blocked, priorities=priorities, handoffs=handoffs
    ).report()
    report["replayed"] = True
    return report


def resume_review(receipts, blocked, *, priorities=None, inherited=None, handoffs=None):
    """Validate the entire original chain before enabling new follow-ups."""
    if not receipts:
        raise ValueError("Missing prior review")
    h = _restore(receipts, blocked, priorities=priorities, handoffs=handoffs)
    if h.receipts != receipts:
        raise ValueError("Prior review mismatch")
    h.prior_count = len(receipts) if inherited is None else inherited
    h.adaptive = h.open_review = True
    return h


def last_feedback(h):
    """Send a result back before the next assignment, without any row content."""
    if not h.receipts or not h.receipts[-1]["stage"].startswith("follow_open_"):
        return None
    ref = h.receipts[-1]["ref"]
    result = h.follow_checks[-1]
    if result["evidence"][-1] != ref:
        raise ValueError("Unbound follow-up")
    reviewers = [result["role"]]
    if h.focus_history and h.focus_history[-1]["ref"] == ref:
        reviewers.extend(h.focus_history[-1]["reviewers"])
    return dict(
        owner=result["role"],
        reviewers=list(dict.fromkeys(reviewers)),
        matches=result["metrics"]["new_matches"],
        size=len(h.receipts),
    )


def restore_handoff(h, choices, successor, requests):
    """Reconstruct everything except untrusted reviewer preferences from the tables."""
    event = last_feedback(h)
    if (
        not event
        or not h.focus
        or len(h.receipts) < h.focus_size
        or successor not in choices
        or not all(stage.startswith("follow_open_") for stage in choices)
        or type(requests) is not dict
        # Older bundles asked only the owner and original citing specialists.
        or set(requests)
        not in (
            set(event["reviewers"]),
            set(event["reviewers"])
            | follow.requesters(h.receipts, h.check_sources, h.live_handoffs),
        )
    ):
        raise ValueError("Invalid specialist checkpoint")
    offered = [s.removeprefix("follow_open_") for s in choices]
    if any(value not in [None, "unavailable", *offered] for value in requests.values()):
        raise ValueError("Unavailable specialist request")
    del event["reviewers"]
    return dict(
        event,
        requests=requests,
        offered=offered,
        selected=successor.removeprefix("follow_open_"),
    )


def serve():
    supervised = "--supervised" in sys.argv[1:]
    checkpoint = "--checkpoint" in sys.argv[1:]
    h = Hunt(
        [
            arg
            for arg in sys.argv[1:]
            if arg
            not in {
                "--supervised",
                "--checkpoint",
                "--adaptive",
                "--open-review",
                "--resume",
            }
        ],
        adaptive="--adaptive" in sys.argv[1:],
        open_review="--open-review" in sys.argv[1:],
    )
    if "--resume" in sys.argv[1:]:
        if not (h.open_review and h.adaptive and checkpoint):
            return
        print(json.dumps({"restore": True}), flush=True)
        receipts = []
        while True:
            item = json.loads(sys.stdin.readline(850002))
            if "restore_count" in item:
                priorities = item.pop("priorities", None)
                if item != {"restore_count": len(receipts)}:
                    return
                break
            if item.get("ref") != f"Q{len(receipts) + 1}":
                return
            receipts.append(item)
        h = resume_review(receipts, h.blocked, priorities=priorities)
        print(json.dumps({"restored": len(receipts)}), flush=True)
    while True:
        preferred = None
        if supervised and h.samples and h.choices():
            from copy import deepcopy

            partial = deepcopy(h).report()
            status = {
                role: sum(
                    1
                    for run in [item["skill"], *item["additional_skills"]]
                    if run["executed"] and run["evidence"]
                )
                for role, item in partial["roles"].items()
            }
            print(
                json.dumps(
                    dict(
                        supervision=h.choices(),
                        sources=follow.sources(h.ranked_options())
                        if h.open_review and not h.queue
                        else {},
                        feedback=last_feedback(h) if h.open_review else None,
                        observations=list(hunt_reasoning.observations(partial))
                        if h.open_review
                        else [],
                        cited=[
                            stage
                            for stage, target in h.ranked_options().items()
                            if hunt_reasoning.supporting_roles(h.focus, target)
                        ]
                        if h.focus
                        else [],
                        comparisons=follow.decision_counts(h, token)
                        if h.open_review
                        else {},
                        skills=status,
                        signal=(h.hypothesis or {}).get("signal"),
                        receipts=len(h.receipts),
                    )
                ),
                flush=True,
            )
            decision = json.loads(sys.stdin.readline(4096))
            if "priorities" in decision:
                packet = decision["priorities"]
                if (
                    set(decision) != {"priorities"}
                    or not checkpoint
                    or not h.open_review
                    or h.focus
                    or not all(
                        stage.startswith("follow_open_") for stage in h.choices()
                    )
                    or packet["size"] != len(h.receipts)
                ):
                    raise ValueError("Unexpected specialist review")
                h.focus = hunt_reasoning.restore_focus(packet, h.receipts, h.blocked)
                h.focus_size = len(h.receipts)
                print(json.dumps({"focused": h.focus_size}), flush=True)
                continue
            if decision.get("stop"):
                h.interrupted = True
                h.gaps.append("Supervisor stopped before dispatch.")
                break
            preferred = decision["stage"]
        plan = h.plan(preferred)
        if not plan:
            break
        print(json.dumps(dict(plan=plan, hypothesis=h.hypothesis)), flush=True)
        line = sys.stdin.readline(150000)
        if not line:
            return
        msg = json.loads(line)
        if msg.get("stop"):
            h.gaps.append("Stopped before the next verified result.")
            break
        try:
            h.accept(msg["table"])
            if checkpoint:
                print(json.dumps(dict(accepted=h.receipts[-1])), flush=True)
                if json.loads(sys.stdin.readline(128)) != {
                    "saved": h.receipts[-1]["ref"]
                }:
                    return
        except (ValueError, KeyError, TypeError):
            h.interrupted = True
            h.gaps.append(
                "Result validation failed. Only earlier verified receipts retained."
            )
            del h.receipts[len(h.samples) :]
            break
    print(json.dumps(dict(report=h.report())), flush=True)


if __name__ == "__main__":
    serve()
