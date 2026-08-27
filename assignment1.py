# CPSC 34000 Algorithms and Data Structures
# Programming Assignment 1
# Menu-driven program that loads car records from a file into a list,
# then lets the user work with them through a set of methods.

INPUT_FILE = "data.txt"
REPORT_FILE = "report.txt"

# Header used any time we print records to the screen or the report.
HEADER = "{:<4}{:<28}{:>7}{:>5}{:>7}{:>6}{:>8}{:>7}{:>6}{:>12}".format(
    "ID", "Name", "MPG", "Cyl", "Disp", "HP", "Weight", "Accel", "Year", "Origin"
)


# ---------------------------------------------------------------------------
# The record data structure. Each record is one car.
# ---------------------------------------------------------------------------
class Record:
    def __init__(self, key, name, mpg, cylinders, displacement,
                 horsepower, weight, acceleration, year, origin):
        self.key = key                      # primary key (integer id)
        self.name = name                    # string
        self.mpg = mpg                      # float
        self.cylinders = cylinders          # int
        self.displacement = displacement    # int
        self.horsepower = horsepower        # int
        self.weight = weight                # int
        self.acceleration = acceleration    # float
        self.year = year                    # int
        self.origin = origin                # string

    # Returns one formatted line for this record, lined up under HEADER.
    def line(self):
        return "{:<4}{:<28}{:>7.1f}{:>5}{:>7}{:>6}{:>8}{:>7.1f}{:>6}{:>12}".format(
            self.key, self.name, self.mpg, self.cylinders, self.displacement,
            self.horsepower, self.weight, self.acceleration, self.year, self.origin
        )


# ---------------------------------------------------------------------------
# Load the list of records from the input file.
# ---------------------------------------------------------------------------
def load_records(infile):
    records = []
    for raw in infile:
        line = raw.strip()
        if line == "":
            continue
        # Split on any run of whitespace (spaces and tabs).
        parts = line.split()
        # parts[0] = id, parts[1] = name, then the numeric fields, then origin.
        key = int(parts[0])
        name = parts[1]
        mpg = float(parts[2])
        cylinders = int(parts[3])
        displacement = int(parts[4])
        horsepower = int(parts[5])
        weight = int(parts[6])
        acceleration = float(parts[7])
        year = int(parts[8])
        origin = parts[9]
        rec = Record(key, name, mpg, cylinders, displacement,
                     horsepower, weight, acceleration, year, origin)
        records.append(rec)
    return records


# ---------------------------------------------------------------------------
# 6.1  Delete the first record from the table.
# ---------------------------------------------------------------------------
def delete_first(records):
    if len(records) == 0:
        print("The table is empty. Nothing to delete.")
        return
    removed = records.pop(0)
    print("The first record (" + removed.name + ") has been deleted.")


# ---------------------------------------------------------------------------
# 6.2  Sum a numeric field (mpg). Return the total to main.
# ---------------------------------------------------------------------------
def sum_mpg(records):
    total = 0.0
    for rec in records:
        total = total + rec.mpg
    return total


# ---------------------------------------------------------------------------
# 6.3  Find the largest value in a numeric field (weight).
#      Return the location (index) of that record to main.
# ---------------------------------------------------------------------------
def find_largest_weight(records):
    if len(records) == 0:
        return -1
    location = 0
    for i in range(1, len(records)):
        if records[i].weight > records[location].weight:
            location = i
    return location


# ---------------------------------------------------------------------------
# 6.4  Sort the table by name (string) in ascending order.
# ---------------------------------------------------------------------------
def sort_by_name(records):
    # Simple selection sort so the logic is clear.
    n = len(records)
    for i in range(n - 1):
        smallest = i
        for j in range(i + 1, n):
            if records[j].name < records[smallest].name:
                smallest = j
        records[i], records[smallest] = records[smallest], records[i]
    print("The table has been sorted by name in ascending order.")


# ---------------------------------------------------------------------------
# 6.5  Sort the table by a numeric field (horsepower) in descending order.
# ---------------------------------------------------------------------------
def sort_by_horsepower_desc(records):
    n = len(records)
    for i in range(n - 1):
        largest = i
        for j in range(i + 1, n):
            if records[j].horsepower > records[largest].horsepower:
                largest = j
        records[i], records[largest] = records[largest], records[i]
    print("The table has been sorted by horsepower in descending order.")


# ---------------------------------------------------------------------------
# 6.6  Print the table to a report file with a centered title and headings.
# ---------------------------------------------------------------------------
def write_report(records):
    width = len(HEADER)
    with open(REPORT_FILE, "w") as out:
        out.write("Automobile Data Report".center(width) + "\n")
        out.write("\n")
        out.write(HEADER + "\n")
        out.write("-" * width + "\n")
        for rec in records:
            out.write(rec.line() + "\n")
    print("The report has been written to " + REPORT_FILE + ".")


# ---------------------------------------------------------------------------
# 6.7.1  Find a record by primary key. Return its location, or -1 if missing.
# ---------------------------------------------------------------------------
def find_Record_Using_Key(records, key):
    for i in range(len(records)):
        if records[i].key == key:
            return i
    return -1


# 6.7.2  Delete the record at a specific location.
def delete_Record_At_Address_Location(records, location):
    removed = records.pop(location)
    print("Record with key " + str(removed.key) + " (" + removed.name +
          ") has been deleted.")


# 6.7  Delete a record based on the primary key.
def delete_Using_Key(records):
    try:
        key = int(input("Enter the key of the record to delete: "))
    except ValueError:
        print("That is not a valid key.")
        return
    location = find_Record_Using_Key(records, key)
    if location == -1:
        print("No record found with key " + str(key) + ".")
        return
    # Show the record before deleting it.
    print(HEADER)
    print(records[location].line())
    answer = input("Are you sure you want to delete this record? (y/n): ")
    if answer.lower() == "y":
        delete_Record_At_Address_Location(records, location)
    else:
        print("Delete cancelled.")


# ---------------------------------------------------------------------------
# 6.8  Add a new record based on the primary key.
# ---------------------------------------------------------------------------
def add_record(records):
    try:
        key = int(input("Enter the new record's key: "))
    except ValueError:
        print("That is not a valid key.")
        return

    # Make sure the key is not already in use.
    if find_Record_Using_Key(records, key) != -1:
        print("Key " + str(key) + " is already in use. Try a new one or cancel.")
        return

    # Accept and validate the rest of the fields.
    name = input("Enter name: ").strip()
    if name == "":
        print("Name cannot be empty. Operation cancelled.")
        return

    mpg = read_float("Enter mpg: ")
    if mpg is None:
        return
    cylinders = read_int("Enter cylinders: ")
    if cylinders is None:
        return
    displacement = read_int("Enter displacement: ")
    if displacement is None:
        return
    horsepower = read_int("Enter horsepower: ")
    if horsepower is None:
        return
    weight = read_int("Enter weight: ")
    if weight is None:
        return
    acceleration = read_float("Enter acceleration: ")
    if acceleration is None:
        return
    year = read_int("Enter model year: ")
    if year is None:
        return
    origin = input("Enter origin: ").strip()
    if origin == "":
        print("Origin cannot be empty. Operation cancelled.")
        return

    new_rec = Record(key, name, mpg, cylinders, displacement,
                     horsepower, weight, acceleration, year, origin)

    # Confirm before adding.
    print(HEADER)
    print(new_rec.line())
    answer = input("Add this record? (y/n): ")
    if answer.lower() == "y":
        records.append(new_rec)
        print("The new record has been added.")
    else:
        print("Add cancelled.")


# Small validation helpers for reading numbers.
def read_int(prompt):
    try:
        return int(input(prompt))
    except ValueError:
        print("That is not a valid whole number. Operation cancelled.")
        return None


def read_float(prompt):
    try:
        return float(input(prompt))
    except ValueError:
        print("That is not a valid number. Operation cancelled.")
        return None


# ---------------------------------------------------------------------------
# 6.9  Display all records on the screen.
# ---------------------------------------------------------------------------
def display_all(records):
    if len(records) == 0:
        print("The table is empty.")
        return
    print(HEADER)
    print("-" * len(HEADER))
    for rec in records:
        print(rec.line())


# ---------------------------------------------------------------------------
# The command-line menu.
# ---------------------------------------------------------------------------
def show_menu():
    print()
    print("=========== MENU ===========")
    print("1. Delete the first record")
    print("2. Sum the mpg field")
    print("3. Find the heaviest car")
    print("4. Sort by name (ascending)")
    print("5. Sort by horsepower (descending)")
    print("6. Write report to file")
    print("7. Delete a record by key")
    print("8. Add a new record")
    print("9. Display all records")
    print("Q. Quit")
    print("============================")


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
def main():
    # Open the input file and load the records.
    infile = open(INPUT_FILE, "r")
    records = load_records(infile)
    infile.close()

    # Open an output/log file as required by the assignment.
    outfile = open("output.txt", "w")
    outfile.write("Program started. Loaded " + str(len(records)) + " records.\n")

    running = True
    while running:
        show_menu()
        choice = input("Enter your choice: ").strip().lower()

        if choice == "1":
            delete_first(records)

        elif choice == "2":
            total = sum_mpg(records)
            print("Total MPG of all records: {:.1f}".format(total))

        elif choice == "3":
            location = find_largest_weight(records)
            if location == -1:
                print("The table is empty.")
            else:
                print("The heaviest car is:")
                print(HEADER)
                print(records[location].line())

        elif choice == "4":
            sort_by_name(records)

        elif choice == "5":
            sort_by_horsepower_desc(records)

        elif choice == "6":
            write_report(records)

        elif choice == "7":
            delete_Using_Key(records)

        elif choice == "8":
            add_record(records)

        elif choice == "9":
            display_all(records)

        elif choice == "q":
            running = False

        else:
            print("Invalid choice. Please try again.")

    # Close all files and stop.
    outfile.write("Program ended with " + str(len(records)) + " records.\n")
    outfile.close()
    print("Goodbye.")


if __name__ == "__main__":
    main()
