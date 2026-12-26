
count = 0
with open("samples/auth.log") as f: 
    for line in f:
        print(line.strip())
        count += 1
print("Total lines:", count)

        