import json
import subprocess
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

BACKEND = Path(__file__).resolve().parents[2] / "backend"
import sys
sys.path.insert(0, str(BACKEND))

from vulnex_core import init_core, router
from vulnex_core import security

ROOT = Path(__file__).resolve().parents[2]
PASSWORD = "correct-horse-battery-staple"


@pytest.fixture
def client(tmp_path):
    init_core(tmp_path / "extension.sqlite")
    app = FastAPI()
    app.include_router(router)
    return TestClient(app)


def admin_and_access_token(client):
    assert client.post("/api/v2/auth/bootstrap", json={"username": "admin", "password": PASSWORD}).status_code == 200
    response = client.post("/api/v2/auth/login", json={"username": "admin", "password": PASSWORD})
    assert response.status_code == 200
    return response.json()["access_token"]


def issue_extension_token(client, access_token):
    response = client.post("/api/v2/extension/token", headers={"Authorization": f"Bearer {access_token}"})
    assert response.status_code == 200, response.text
    token = response.json()["access_token"]
    assert security.decode_token(token)["token_use"] == "extension"
    return token


def test_backend_issues_limited_extension_token(client):
    access = admin_and_access_token(client)
    extension_token = issue_extension_token(client, access)
    extension_headers = {"Authorization": f"Bearer {extension_token}"}

    assert client.get("/api/v2/auth/me", headers=extension_headers).status_code == 401
    assert client.get("/api/v2/extension/authorization?origin=http://127.0.0.1", headers=extension_headers).status_code == 200


def test_extension_observation_requires_extension_token_and_redacts_fields(client):
    access = admin_and_access_token(client)
    access_headers = {"Authorization": f"Bearer {access}"}
    created = client.post("/api/v2/authorizations", headers=access_headers, json={
        "domain": "127.0.0.1", "lab_mode": True, "scope": {"ports": [8100]}, "rate_limit_rps": 2,
    })
    assert created.status_code == 200, created.text
    extension_token = issue_extension_token(client, access)
    extension_headers = {"Authorization": f"Bearer {extension_token}"}
    payload = {
        "origin": "http://127.0.0.1:8100",
        "url": "http://127.0.0.1:8100/login?token=must-not-persist#fragment",
        "method": "GET",
        "status_code": 200,
        "headers": {"Server": "test", "Authorization": "secret", "Set-Cookie": "secret"},
        "cookie_names": ["session"],
        "forms": [{"password": "secret"}],
        "scripts": ["app.js"],
    }
    assert client.post("/api/v2/extension/observations", headers=access_headers, json=payload).status_code == 401
    response = client.post("/api/v2/extension/observations", headers=extension_headers, json=payload)
    assert response.status_code == 200, response.text
    stored = client.get("/api/v2/extension/observations", headers=access_headers).json()[0]["observation"]
    assert stored["url"] == "http://127.0.0.1:8100/login"
    assert "token=must-not-persist" not in json.dumps(stored)
    assert stored["headers"] == {"server": "test"}
    assert stored["cookie_names"] == [] and stored["forms"] == []


def test_background_rejects_payload_only_origin_and_does_not_fabricate_tokens():
    script = r'''const fs=require("fs"),vm=require("vm"),assert=require("assert");
const source=fs.readFileSync("extension/background.js","utf8");
const data={backend:"http://127.0.0.1:8100",token:"expired-backend-token",token_expires_at:0,enabled:true,authorizedOrigins:["https://allowed.example"],pendingObservations:[]};
let messageListener;
const chrome={runtime:{id:"vulnex",getURL:()=>"chrome-extension://vulnex/",onMessage:{addListener:f=>messageListener=f}},
storage:{local:{get:async defaults=>({...defaults,...data}),set:async values=>Object.assign(data,values)}},
alarms:{create(){},onAlarm:{addListener(){}}},webRequest:{onHeadersReceived:{addListener(){}}}};
vm.runInNewContext(source,{chrome,fetch:async()=>({ok:false,status:401}),URL,Date,Set,Promise});
const popup={id:"vulnex",url:"chrome-extension://vulnex/popup.html"};
(async()=>{
 const state=await new Promise(resolve=>messageListener({type:"get-state"},popup,resolve));
 assert.equal(state.enabled,false); assert.equal(state.token,"expired-backend-token"); assert.equal(data.token,"expired-backend-token");
 messageListener({type:"collect-observation",data:{origin:"https://allowed.example",url:"https://allowed.example/a",script_metadata:["x"]}},
  {id:"vulnex",url:"https://attacker.example/a",tab:{id:1},frameId:0},()=>{});
 await new Promise(resolve=>setTimeout(resolve,0));
 assert.deepEqual(data.pendingObservations,[]);
 console.log("background sender-origin and expired-token checks passed");
})().catch(error=>{console.error(error);process.exitCode=1});'''
    result = subprocess.run(["node", "-e", script], cwd=ROOT, text=True, capture_output=True, check=False)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "checks passed" in result.stdout
