def publish(archive, rows):
    batch = list(rows)
    archive.replace(batch)
