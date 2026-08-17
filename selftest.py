import os,tempfile
from pathlib import Path
work=Path(tempfile.mkdtemp(prefix="sentinelzt-test-")); os.environ["ZT_DATABASE"]=str(work/"test.db")
import app
from core import AccessContext,evaluate,verify_chain
def run():
 allow=evaluate(AccessContext(True,"Engineer",True,True,True,5,"Corporate","Confidential",("Engineer",)))
 assert allow.outcome=="ALLOW"
 step=evaluate(AccessContext(True,"Engineer",False,True,True,10,"Public Wi-Fi","Confidential",("Engineer",)))
 assert step.outcome=="STEP_UP" and step.risk>=28
 deny=evaluate(AccessContext(True,"Contractor",True,True,True,5,"Corporate","Restricted",("Finance Analyst",)))
 assert deny.outcome=="DENY"
 posture=evaluate(AccessContext(True,"Clinician",True,False,False,30,"Home","Restricted",("Clinician",)))
 assert posture.outcome=="DENY"
 c=app.app.test_client(); landing=c.get("/"); assert landing.status_code==200 and b"Zero Trust Security, made understandable" in landing.data and b"Your complete journey" in landing.data; assert c.get("/login").status_code==200
 assert c.post("/login",data={"email":"ada@sentinel.test","password":"demo1234"}).status_code==302
 dashboard=c.get("/dashboard"); assert dashboard.status_code==200 and b"Your Zero Trust journey" in dashboard.data and b"policy checkpoint" in dashboard.data
 r=c.post("/dashboard",data={"device_id":1,"resource_id":1,"network":"Corporate"},follow_redirects=True); assert b"STEP_UP" in r.data
 assert c.post("/step-up",data={"otp":"000000"},follow_redirects=True).status_code==200
 c.post("/step-up",data={"otp":"246810"}); r=c.post("/dashboard",data={"device_id":1,"resource_id":1,"network":"Corporate"},follow_redirects=True); assert b"ALLOW" in r.data
 c.get("/logout"); c.post("/login",data={"email":"admin@sentinel.test","password":"admin1234"}); assert c.get("/security").status_code==200
 with app.app.app_context():
  rows=app.db().execute("SELECT * FROM access_events ORDER BY id").fetchall(); assert verify_chain(rows); assert app.db().execute("SELECT count(*) FROM access_sessions WHERE status='ACTIVE'").fetchone()[0]>=1
 c.post("/security",data={"action":"quarantine","device_id":1})
 with app.app.app_context():
  assert app.db().execute("SELECT compliant FROM devices WHERE id=1").fetchone()[0]==0; assert app.db().execute("SELECT count(*) FROM access_sessions WHERE device_id=1 AND status='ACTIVE'").fetchone()[0]==0
 # Administrator creates a tenant; user requests identity; admin approves role and policy.
 r=c.post("/admin/organizations",data={"action":"create","name":"Aster Labs","industry":"Research","domain":"aster.example"},follow_redirects=True); assert b"Aster Labs" in r.data
 with app.app.app_context(): org_id=app.db().execute("SELECT id FROM organizations WHERE name='Aster Labs'").fetchone()[0]
 c.get("/logout")
 r=c.post("/register",data={"organization_id":org_id,"name":"Ifeoma Nwosu","email":"ifeoma@example.test","department":"Technology","role":"Engineer","password":"SecurePass9"}); assert r.status_code==302 and "/login" in r.location
 r=c.post("/login",data={"email":"ifeoma@example.test","password":"SecurePass9"},follow_redirects=True); assert b"failed or account is disabled" in r.data
 c.post("/login",data={"email":"admin@sentinel.test","password":"admin1234"})
 with app.app.app_context(): user=app.db().execute("SELECT * FROM users WHERE email='ifeoma@example.test'").fetchone()
 r=c.post("/admin/identities",data={"user_id":user["id"],"organization_id":org_id,"role":"Engineer","state":"1"},follow_redirects=True); assert b"APPROVED" in r.data
 r=c.post("/admin/resources",data={"action":"create","organization_id":org_id,"name":"Research Repository","description":"Protected experiment records","zone":"Research enclave","sensitivity":"Restricted","role_Engineer":"on","require_managed":"on","require_compliant":"on","require_mfa":"on","max_risk":"30","network_Corporate":"on","network_Home":"on"},follow_redirects=True); assert b"Research Repository" in r.data
 with app.app.app_context(): resource_id=app.db().execute("SELECT id FROM resources WHERE name='Research Repository'").fetchone()[0]
 c.get("/logout"); assert c.post("/login",data={"email":"ifeoma@example.test","password":"SecurePass9"}).status_code==302
 r=c.post("/devices",data={"name":"Ifeoma Workstation","platform":"Ubuntu Linux","enrollment_code":"TRUST-2026","patched":"on","encrypted":"on","locked":"on","endpoint":"on"},follow_redirects=True); assert b"COMPLIANT" in r.data
 with app.app.app_context():
  user=app.db().execute("SELECT * FROM users WHERE email='ifeoma@example.test'").fetchone(); device=app.db().execute("SELECT * FROM devices WHERE owner_id=?",(user["id"],)).fetchone(); assert device["managed"] and device["compliant"] and device["risk"]==8
 r=c.post("/dashboard",data={"device_id":device["id"],"resource_id":resource_id,"network":"Corporate"},follow_redirects=True); assert b"STEP_UP" in r.data
 c.post("/step-up",data={"otp":"246810"}); r=c.post("/dashboard",data={"device_id":device["id"],"resource_id":resource_id,"network":"Corporate"},follow_redirects=True); assert b"Session established" in r.data
 with app.app.app_context(): sid=app.db().execute("SELECT id FROM access_sessions WHERE user_id=? AND status='ACTIVE'",(user["id"],)).fetchone()[0]
 r=c.post(f"/sessions/{sid}/revoke",follow_redirects=True); assert b"REVOKED" in r.data
 print("PASS: organisations, approval, policy authoring, device trust, MFA, enforcement and audit")
if __name__=="__main__": run()
