class Archive:
    def __init__(self, rows):
        self.rows = list(rows)

    def replace(self, rows):
        self.rows.clear()
        self.rows.extend(rows)
