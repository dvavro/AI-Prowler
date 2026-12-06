"""Check that ai_prowler_mcp.py loads the CRM tools: python check_crm_hookup.py

Imports AI Prowler's MCP module in this separate process (it does not start a
server) and lists the crm_ tools it registered. Changes no data.
"""
import asyncio
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.dirname(HERE)                      # AI-Prowler\CRM -> AI-Prowler
if not os.path.isfile(os.path.join(APP, "ai_prowler_mcp.py")):
    APP = os.path.join(os.path.dirname(HERE), "AI-Prowler")   # old side-by-side layout
sys.path.insert(0, APP)
os.chdir(APP)

import ai_prowler_mcp  # noqa: E402

tools = asyncio.run(ai_prowler_mcp.mcp.list_tools())
crm = sorted(t.name for t in tools if t.name.startswith("crm_"))
print("CRM loaded from:", os.path.dirname(sys.modules["crm_mcp_tools"].__file__))
print(f"{len(tools)} tools in total, {len(crm)} CRM tools:")
for name in crm:
    print(" -", name)
# Phone screens: crm_app must be callable through the Jobs app's /pwa-api
# (allowed via _CRM_PWA_TOOLS) but must NOT be one of Claude's tools.
import json  # noqa: E402
phone_ok = ("crm_app" in getattr(ai_prowler_mcp, "_CRM_PWA_TOOLS", ())
            and callable(getattr(ai_prowler_mcp, "crm_app", None))
            and "crm_app" not in crm)
if phone_ok:
    reply = json.loads(ai_prowler_mcp.crm_app("customers", {"search": ""}))   # read-only
    phone_ok = bool(reply.get("ok"))
    print("Phone screens: crm_app answers,", len(reply.get("data", {}).get("customers", [])), "customer(s)")
else:
    print("Phone screens: crm_app is NOT hooked up")
import crm_sales_tools
sales_ok = crm_sales_tools.CREATE_CUSTOMER is not None
print("Sales: lead -> customer uses AI Prowler's create_customer" if sales_ok
      else "Sales: create_customer is NOT passed in")
sys.exit(0 if len(crm) == 45 and phone_ok and sales_ok else 1)
