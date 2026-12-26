
count = 0
failed = 0
with open("samples/auth.log") as f: 
    for line in f:
        count += 1
        if "Failed password" in line:
            print(line.strip())
            failed += 1
print("Total lines:", count)
print("Failed logins:", failed)


        