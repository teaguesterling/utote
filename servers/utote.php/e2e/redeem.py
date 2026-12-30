"""Redeems the code in RELAY_CODE with a fresh key, and prints the status. For missing-column.sh."""
import os, sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[3] / "spec" / "conformance"))
from conftest import BASE, client
from test_dpop import new_key, proof

headers = {"Origin": BASE, "DPoP": proof(new_key(), "POST", "/connect/redeem")}
print(client(None).post("/connect/redeem", json={"code": os.environ["RELAY_CODE"]}, headers=headers).status_code)
