
from collections import Counter
count = 0
failed = 0
attempts = Counter()
THRESHOLD = 5
with open("samples/auth.log") as f: 
    for line in f:
        count += 1
        if "Failed password" in line:
            words = line.split()
            ip = words[-4]
            attempts[ip] += 1
            failed += 1
print("Total lines:", count)
print("Failed logins:", failed)
for ip, total in attempts.most_common():
    print(ip, "-", total, "failed attempts")
    if total >= THRESHOLD:
        print("ALERT: possible brute-force attack from", ip)
        


        