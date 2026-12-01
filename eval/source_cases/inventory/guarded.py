class Warehouse:
    def __init__(self, site, rows):
        self.site = site
        self.stock = [row for row in rows if row["site"] == site]
