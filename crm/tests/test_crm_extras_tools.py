import datetime
import sqlite3

import crm_extras_tools as xt
import crm_mcp_tools
import crm_sales

TODAY = datetime.date.today()


def tool(name):
    return {fn.__name__: fn for fn in xt.TOOLS}[name]


def day(n):
    return (TODAY + datetime.timedelta(days=n)).isoformat()


def test_tools_registered(db_path):
    names = [fn.__name__ for fn in crm_mcp_tools.TOOLS]
    assert "crm_software_account" in names and "crm_seasonal_reminders" in names
    assert "crm_seasonal_reminders" in crm_mcp_tools.MANAGER_ONLY
    for fn in xt.TOOLS:
        assert fn.__doc__ and "Voice examples" in fn.__doc__


def test_software_account_tool(db_path):
    crm_sales.apply_setup(db_path, "software")
    did = crm_sales.add_deal(db_path, "Desert Bloom Cafe", customer_id="CUST-0001", value=99)["deal_id"]
    out = tool('crm_software_account')(deal_id=did, demo_date=day(-2), trial_start=day(0), plan="Pro")
    assert f"Trial ends {day(14)}" in out and "Check in after the demo" in out
    due = tool('crm_software_account')()
    assert "Follow-ups due (1)" in due
    task = int(due.split("task #")[1].split()[0])
    assert "done" in tool('crm_software_account')(task_id=task)
    assert tool('crm_software_account')() == "No follow-up reminders due."
    out = tool('crm_software_account')(deal_id=did, start_setup=True)
    assert "0 of 5 done" in out
    step = int(out.split("step #")[1].split()[0])
    assert "4 step(s) left" in tool('crm_software_account')(step_id=step)
    assert tool('crm_software_account')(deal_id=999).startswith("Could not do that")


def test_seasonal_tool(db_path):
    conn = sqlite3.connect(db_path)
    conn.execute("INSERT INTO jobs VALUES ('JOB-0303','CUST-0002',?,'Pressure washing','Completed',400)", (day(-100),))
    conn.commit()
    conn.close()
    assert tool('crm_seasonal_reminders')() == "No seasonal reminders yet."
    out = tool('crm_seasonal_reminders')(service_type="Pressure washing", month=str(TODAY.month), day=1)
    assert "1 customer(s) would get it" in out
    sid = int(out.split("#")[1].split()[0])
    assert "READY NOW" in tool('crm_seasonal_reminders')()
    assert "CUST-0002" in tool('crm_seasonal_reminders')(season_id=sid, who=True)
    assert "is ready (draft)" in tool('crm_seasonal_reminders')(season_id=sid, make_message=True)
    assert "already made" in tool('crm_seasonal_reminders')(season_id=sid, make_message=True)
    assert "turned off" in tool('crm_seasonal_reminders')(season_id=sid, active=False)
