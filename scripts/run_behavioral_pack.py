#!/usr/bin/env python3
"""Offline replay for cross-domain behavioral detectors."""
from __future__ import annotations
import collections, datetime as dt, json, pathlib, sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from scripts.behavioral_baseline_state import encode_counts,decode_counts
def field(e,p):
 v=e
 for part in p.split("."):
  if not isinstance(v,dict) or part not in v:return None
  v=v[part]
 return v
def timestamp(e):
 s=e.get("@timestamp")
 if not isinstance(s,str):raise ValueError("event requires @timestamp")
 try:t=dt.datetime.fromisoformat(s.replace("Z","+00:00"))
 except ValueError as x:raise ValueError(f"invalid @timestamp {s!r}") from x
 if t.tzinfo is None:raise ValueError("@timestamp must include timezone")
 return t.astimezone(dt.timezone.utc)
def dedupe(events):
 seen={};out=[]
 for e in events:
  if not isinstance(e,dict):raise ValueError("event must be an object")
  eid=field(e,"event.id")
  if not isinstance(eid,str) or not eid.strip():raise ValueError("event.id is required and must be non-empty")
  fp=json.dumps(e,sort_keys=True,separators=(",",":"))
  if eid in seen:
   if seen[eid]!=fp:raise ValueError(f"conflicting records share event.id {eid!r}")
   continue
  seen[eid]=fp
  timestamp(e);out.append(e)
 return out

def req(e,p):
 v=field(e,p)
 if not isinstance(v,str) or not v.strip():raise ValueError(f"event requires non-empty {p}")
 return v.strip()
def finding(d,sig,sev,entity,start,end,evidence,why):
 return {"schema_version":"1.0","detector_id":d,"signal":sig,"severity":sev,"entity":entity,
 "window":{"start":start.isoformat().replace("+00:00","Z"),"end":end.isoformat().replace("+00:00","Z")},
 "evidence":evidence,"explanation":why}
def fit_windows(training):
 return encode_counts(((req(e,"user.id"),req(e,"host.id")),(req(e,"process.parent.name").lower(),req(e,"process.name").lower())) for e in dedupe(training))
def windows(d,training,evaluation):
 return score_windows(d,fit_windows(training),evaluation)
def score_windows(d,baseline_rows,evaluation):
 cfg=d["algorithm"];minimum=int(cfg["minimum_baseline_observations"]);shells={x.lower() for x in cfg["shell_executables"]}
 base,totals=decode_counts(baseline_rows,2,2)
 out=[]
 for e in dedupe(evaluation):
  key=(req(e,"user.id"),req(e,"host.id"));parent=req(e,"process.parent.name").lower();child=req(e,"process.name").lower()
  if totals[key]<minimum or child not in shells or base[key][(parent,child)]:continue
  t=timestamp(e);out.append(finding(d["id"],"novel_shell_parent_child_pair","high",
   {"user_id":key[0],"host_id":key[1],"parent_process":parent,"child_process":child},t,t+dt.timedelta(seconds=1),
   {"baseline_process_events":totals[key],"pair_baseline_count":0},
   "A shell or command interpreter was launched by a parent-child pair absent from the mature user-and-host training baseline."))
 return out
def identity(d,training,evaluation):
 del training
 cfg=d["algorithm"];first=cfg["first_action"];second=cfg["second_action"];limit=int(cfg["maximum_sequence_minutes"])
 grouped=collections.defaultdict(list)
 for e in dedupe(evaluation):
  if field(e,"event.outcome")!="success" or field(e,"identity.target.type")!="service_principal":continue
  target=req(e,"identity.target.id");req(e,"identity.actor.id");action=field(e,"event.action")
  if action in {first,second}:grouped[target].append(e)
 out=[]
 for target,events in grouped.items():
  events.sort(key=timestamp);a=[e for e in events if field(e,"event.action")==first];b=[e for e in events if field(e,"event.action")==second]
  for start_event in a:
   t1=timestamp(start_event);match=next((e for e in b if t1<=timestamp(e)<=t1+dt.timedelta(minutes=limit)),None)
   if match is None:continue
   t2=timestamp(match)
   out.append(finding(d["id"],"credential_then_privilege_assignment","critical",
    {"service_principal_id":target,"credential_change_actor":str(field(start_event,"identity.actor.id") or "unknown"),"role_assignment_actor":str(field(match,"identity.actor.id") or "unknown")},
    t1,t2,{"sequence_events":2,"elapsed_seconds":int((t2-t1).total_seconds()),"correlation_key":"identity.target.id"},
    "A service principal credential was added and a privileged role assignment followed within the configured correlation window. Review both actors and the application owner."))
 return out
def fit_cloud(training):
 return encode_counts(((req(e,"cloud.actor.id"),),(req(e,"cloud.api.operation"),)) for e in dedupe(training) if field(e,"event.outcome")=="success")
def cloud(d,training,evaluation):
 return score_cloud(d,fit_cloud(training),evaluation)
def score_cloud(d,baseline_rows,evaluation):
 c=d["algorithm"];minbase=int(c["minimum_baseline_events"]);mincount=int(c["minimum_evaluation_count"]);mult=float(c["spike_multiplier"]);mins=int(c["window_minutes"])
 if not 1<=mins<=1440:raise ValueError("window_minutes must be between 1 and 1440")
 base,tot=decode_counts(baseline_rows,1,1)
 groups=collections.defaultdict(collections.Counter)
 for e in dedupe(evaluation):
  if field(e,"event.outcome")!="success":continue
  actor=req(e,"cloud.actor.id");op=req(e,"cloud.api.operation");t=timestamp(e);width=mins*60
  start=dt.datetime.fromtimestamp((int(t.timestamp())//width)*width,tz=dt.timezone.utc);groups[(actor,start)][op]+=1
 out=[]
 for (actor,start),ops in groups.items():
  n=tot[(actor,)];evaln=sum(ops.values())
  if n<minbase:continue
  for op,count in ops.items():
   prior=base[(actor,)][(op,)];bs=prior/n;es=count/evaln
   if count>=mincount and bs>0 and es>=bs*mult:
    out.append(finding(d["id"],"cloud_api_operation_burst","high",{"cloud_actor_id":actor,"api_operation":op},
     start,start+dt.timedelta(minutes=mins),{"baseline_events":n,"baseline_operation_count":prior,"evaluation_operation_count":count,"baseline_share":round(bs,8),"evaluation_share":round(es,8)},
     "A successful cloud API operation's share exceeded its historical actor-specific share by the configured multiplier in a bounded window."))
 return out
def fit_ai(training):
 return encode_counts(((req(e,"ai.agent.id"),),(req(e,"ai.agent.tool.name").lower(),)) for e in dedupe(training))
def ai(d,training,evaluation):
 return score_ai(d,fit_ai(training),evaluation)
def score_ai(d,baseline_rows,evaluation):
 c=d["algorithm"];minimum=int(c["minimum_baseline_invocations"]);risky={x.lower() for x in c["sensitive_risk_classes"]}
 base,tot=decode_counts(baseline_rows,1,1)
 out=[]
 for e in dedupe(evaluation):
  agent=req(e,"ai.agent.id");tool=req(e,"ai.agent.tool.name").lower();risk=req(e,"ai.agent.tool.risk");t=timestamp(e)
  if isinstance(risk,str) and risk.lower() in risky:
   out.append(finding(d["id"],"sensitive_tool_invocation","critical",{"agent_id":agent,"tool_name":tool,"tool_risk":risk.lower()},t,t+dt.timedelta(seconds=1),
    {"baseline_invocations":tot[(agent,)],"tool_baseline_count":base[(agent,)][(tool,)]},"The agent invoked a tool classified by the governed adapter as sensitive. This classification is a risk signal, not proof of abuse."))
  elif tot[(agent,)]>=minimum and base[(agent,)][(tool,)]==0:
   out.append(finding(d["id"],"novel_tool_invocation","medium",{"agent_id":agent,"tool_name":tool,"tool_risk":str(risk or "unclassified")},t,t+dt.timedelta(seconds=1),
    {"baseline_invocations":tot[(agent,)],"tool_baseline_count":0},"The agent invoked a tool absent from its mature training baseline; validate tool inventory, policy, and workload change context."))
 return out
RUNNERS={"windows-process-lineage-novelty":windows,"identity-service-principal-escalation-sequence":identity,"cloud-api-operation-burst":cloud,"ai-agent-sensitive-tool-behavior":ai}
def load(path):
 rows=[]
 for n,line in enumerate(path.read_text().splitlines(),1):
  if not line.strip():continue
  try:x=json.loads(line)
  except json.JSONDecodeError as e:raise ValueError(f"{path}:{n}: invalid JSON: {e}") from e
  if not isinstance(x,dict):raise ValueError(f"{path}:{n}: event must be object")
  rows.append(x)
 return rows
def main():
 sys.path.insert(0,str(ROOT))
 from scripts.behavioral_engine import main as unified_main
 return unified_main({"parent_child_novelty","identity_sequence","api_operation_burst","agent_tool_behavior"})
if __name__=="__main__":raise SystemExit(main())
