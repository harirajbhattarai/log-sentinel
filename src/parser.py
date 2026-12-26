
count = 0
failed = 0
with open("samples/auth.log") as f: 
    for line in f:
        count += 1
        if "Failed password" in line:
            words = line.split()
            ip = words[-4]
            print(ip)
            failed += 1
print("Total lines:", count)
print("Failed logins:", failed)


        