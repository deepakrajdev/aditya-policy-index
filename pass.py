import sqlite3, hashlib, datetime
conn = sqlite3.connect("policywatch.db")
depts = ["Compliance","Legal","Actuarial","Finance","HR","IT","Operations",
         "Distribution","Risk Management","Investment","Underwriting",
         "Customer Service","Marketing","Audit","Product Development"]
for dept in depts:
    user = dept.replace(" ","").lower()
    pwd  = "Org@" + dept.replace(" ","")[:4]
    conn.execute(
        "INSERT OR IGNORE INTO users (username,password_sha,role,dept_name,created_at) VALUES (?,?,?,?,?)",
        (user, hashlib.sha256(pwd.encode()).hexdigest(), "user", dept, datetime.datetime.now().isoformat())
    )
    print(f"  {user} / {pwd}")
conn.commit(); conn.close()
