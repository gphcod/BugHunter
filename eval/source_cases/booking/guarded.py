class Ledger:
    def __init__(self):
        self.entries = {}

    def contains(self, reference):
        return reference in self.entries

    def record(self, reference, amount):
        self.entries.setdefault(reference, amount)

    def total(self):
        return sum(self.entries.values())
