
import csv
import os

file_path = "instagram_data.csv"

if not os.path.exists(file_path):
    print("Dataset file not found!")
else:
    with open(file_path, "r", encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)

        print("\nDATASET VERIFICATION")
        print("--------------------")

        print("\nColumn Names:")
        print(reader.fieldnames)

        rows = list(reader)

        print("\nTotal Rows:", len(rows))
        print("Total Columns:", len(reader.fieldnames))

        print("\nFirst 5 Records:")
        for row in rows[:5]:
            print(row)

        print("\nDataset loaded successfully!")
