#!/usr/bin/env python3
"""
Independent Work 1: Discretionary (DAC) information security policy model.
Variant 19: 5 subjects (users), 5 objects.

Permission cell is a 3-bit number (0..7):
    bit 1 (weight 1) = Delegate Rights
    bit 2 (weight 2) = Write Access
    bit 3 (weight 4) = Read Access
"""
import random
import sys

USERS = ["Admin", "Damir", "Aruzhan", "Nurlan", "Madina"]   # 5 subjects, first is administrator
ADMIN = "Admin"
N_OBJECTS = 5                                                # 5 objects
OBJECTS = [f"Object{i}" for i in range(1, N_OBJECTS + 1)]

DELEGATE, WRITE, READ = 1, 2, 4                              # bit weights 2^0, 2^1, 2^2
RIGHT_BY_NAME = {"read": READ, "write": WRITE, "grant": DELEGATE, "delegate": DELEGATE}
RIGHT_NAMES = [(READ, "Read"), (WRITE, "Write"), (DELEGATE, "Delegate Rights")]


def has_bit(value: int, n: int) -> bool:
    """n-th bit (n = 1, 2, 3): integer division by 2^(n-1), quotient must be odd."""
    return (value // 2 ** (n - 1)) % 2 == 1


def has_right(value: int, right: int) -> bool:
    n = {DELEGATE: 1, WRITE: 2, READ: 3}[right]
    return has_bit(value, n)


def describe(value: int) -> str:
    if value == 0:
        return "Deny"
    if value == 7:
        return "Full Access"
    return ", ".join(name for bit, name in RIGHT_NAMES if has_right(value, bit))


def build_matrix(rng: random.Random):
    """Rows = subjects, columns = objects. Admin has Full Access (7) everywhere."""
    matrix = []
    for user in USERS:
        if user == ADMIN:
            matrix.append([7] * N_OBJECTS)
        else:
            matrix.append([rng.randint(0, 7) for _ in range(N_OBJECTS)])
    return matrix


def print_matrix(matrix):
    w0 = max(len("Subject/Object"), max(len(u) for u in USERS)) + 2
    cols = [max(len(o), max(len(describe(row[j])) for row in matrix)) + 2 for j, o in enumerate(OBJECTS)]
    line = "-" * (w0 + sum(cols))
    print(line)
    print("Subject/Object".ljust(w0) + "".join(o.ljust(cols[j]) for j, o in enumerate(OBJECTS)))
    print(line)
    for i, user in enumerate(USERS):
        print(user.ljust(w0) + "".join(describe(matrix[i][j]).ljust(cols[j]) for j in range(N_OBJECTS)))
    print(line)


def ask_object(prompt):
    raw = input(prompt).strip()
    if not raw.isdigit() or not (1 <= int(raw) <= N_OBJECTS):
        return None
    return int(raw) - 1


def session(matrix, user):
    u = USERS.index(user)
    print(f"Identification succeeded. Welcome to the system.")
    print("Your permissions:")
    for j, obj in enumerate(OBJECTS):
        print(f"  {obj}: {describe(matrix[u][j])}")
    while True:
        cmd = input("Awaiting your commands> ").strip().lower()
        if cmd in ("read", "write"):
            j = ask_object("Which object is the operation performed on? ")
            if j is None:
                print("Operation failed. No such object.")
                continue
            if has_right(matrix[u][j], RIGHT_BY_NAME[cmd]):
                print("Operation succeeded.")
            else:
                print("Operation denied. You do not have permission to perform this action.")
        elif cmd == "grant":
            j = ask_object("For which object is the right being granted? ")
            if j is None:
                print("Operation failed. No such object.")
                continue
            right_name = input("Which right is being granted? ").strip().lower()
            target = input("To which user is the right being granted? ").strip()
            if right_name not in RIGHT_BY_NAME:
                print("Operation failed. Unknown right (use read, write or grant).")
                continue
            if target not in USERS:
                print("Operation failed. Unknown user.")
                continue
            right = RIGHT_BY_NAME[right_name]
            # delegating requires the Delegate Rights bit AND owning the right being passed on
            if has_right(matrix[u][j], DELEGATE) and has_right(matrix[u][j], right):
                t = USERS.index(target)
                if not has_right(matrix[t][j], right):
                    matrix[t][j] += right            # set the bit in the target's cell
                print("Operation succeeded.")
            else:
                print("Operation denied. You do not have permission to perform this action.")
        elif cmd == "quit":
            print(f"Session for user {user} ended. Goodbye!")
            return
        else:
            print("Unknown command. Available: read, write, grant, quit.")


def main():
    seed = int(sys.argv[1]) if len(sys.argv) > 1 else None   # optional seed for reproducible demo
    matrix = build_matrix(random.Random(seed))
    print("Access matrix (variant 19: 5 users, 5 objects):")
    print_matrix(matrix)
    print("Type a login to start, or 'exit' to stop the program.")
    while True:
        try:
            user = input("User: ").strip()
        except EOFError:
            break
        if user.lower() == "exit":
            print("Final access matrix:")
            print_matrix(matrix)
            break
        if user not in USERS:
            print("Identification failed. Unknown user.")
            continue
        try:
            session(matrix, user)
        except EOFError:
            break


if __name__ == "__main__":
    main()
