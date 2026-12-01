class Ledger:
    def __init__(self):
        self.entries = []

    def contains(self, reference):
        return any(ref == reference for ref, _ in self.entries)

    def record(self, reference, amount):
        self.entries.append((reference, amount))

    def total(self):
        return sum(amount for _, amount in self.entries)
