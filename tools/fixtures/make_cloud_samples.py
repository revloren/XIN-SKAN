"""Builds the SQLite fixtures of tests/XINSkan.CloudTests/Samples with Python's own sqlite3.

Deterministic: the same script gives the same rows. The tests check XIN SKAN's reader against what SQLite itself
wrote. Usage: python3 tools/fixtures/make_cloud_samples.py tests/XINSkan.CloudTests/Samples
"""
import os
import shutil
import sqlite3
import sys

OUT = sys.argv[1]
UNIX_2026_11_08_18 = 1794160800
WEBKIT_2026_11_08_18 = (UNIX_2026_11_08_18 + 11644473600) * 1_000_000  # 2026-11-08 18:00:00 UTC in µs since 1601


def fresh(name):
    path = os.path.join(OUT, name)
    for suffix in ("", "-wal", "-shm", "-journal"):
        if os.path.exists(path + suffix):
            os.remove(path + suffix)
    return path


def chromium():
    path = fresh("chromium-History")
    c = sqlite3.connect(path)
    c.execute("PRAGMA page_size=1024")
    c.execute("""CREATE TABLE downloads (id INTEGER PRIMARY KEY,guid VARCHAR NOT NULL,current_path LONGVARCHAR NOT NULL,
        target_path LONGVARCHAR NOT NULL,start_time INTEGER NOT NULL,received_bytes INTEGER NOT NULL,total_bytes INTEGER NOT NULL,
        state INTEGER NOT NULL,danger_type INTEGER NOT NULL,interrupt_reason INTEGER NOT NULL,hash BLOB NOT NULL,end_time INTEGER NOT NULL,
        opened INTEGER NOT NULL,last_access_time INTEGER NOT NULL,transient INTEGER NOT NULL,referrer VARCHAR NOT NULL,site_url VARCHAR NOT NULL,
        embedder_download_data VARCHAR NOT NULL,tab_url VARCHAR NOT NULL,tab_referrer_url VARCHAR NOT NULL,http_method VARCHAR NOT NULL,
        by_ext_id VARCHAR NOT NULL,by_ext_name VARCHAR NOT NULL,by_web_app_id VARCHAR NOT NULL,etag VARCHAR NOT NULL,last_modified VARCHAR NOT NULL,
        mime_type VARCHAR(255) NOT NULL,original_mime_type VARCHAR(255) NOT NULL)""")
    c.execute("""CREATE TABLE downloads_url_chains (id INTEGER NOT NULL,chain_index INTEGER NOT NULL,url LONGVARCHAR NOT NULL,
        PRIMARY KEY (id, chain_index))""")
    # Visited pages: present in a real History file, never read by XIN SKAN.
    c.execute("CREATE TABLE urls(id INTEGER PRIMARY KEY AUTOINCREMENT,url LONGVARCHAR,title LONGVARCHAR,visit_count INTEGER DEFAULT 0 NOT NULL)")
    c.executemany("INSERT INTO urls(url,title) VALUES(?,?)", [(f"https://private.example/page/{i}", f"private {i}") for i in range(3000)])

    def dl(i, target, urls, state=1, danger=0, opened=1, size=1000, mime="application/java-archive", tab=""):
        start = WEBKIT_2026_11_08_18 + i * 60_000_000
        c.execute("INSERT INTO downloads VALUES(?,?,?,?,?,?,?,?,?,0,x'',?,?,?,0,?,?,'',?,'','GET','','','','','',?,?)",
                  (i, f"guid-{i}", target, target, start, size if state == 1 else size // 2, size, state, danger, start + 5_000_000,
                   opened, start + 3_600_000_000 if opened else 0, urls[0] if len(urls) > 1 else "https://ref.example/", "https://site.example/", tab, mime, mime))
        for n, u in enumerate(urls):
            c.execute("INSERT INTO downloads_url_chains VALUES(?,?,?)", (i, n, u))

    dl(1, r"C:\Users\player\Downloads\wurst-client-7.41.jar", ["https://wurst.example/go/latest", "https://cdn.wurst.example/files/Wurst-Client-v7.41.jar"],
       tab="https://forum.example/thread/42")
    dl(2, r"C:\Users\player\Downloads\injector.exe", ["https://files.example/injector.exe"], state=1, danger=6, mime="application/x-msdownload")
    dl(3, r"C:\Users\player\Downloads\big.zip", ["https://files.example/big.zip"], state=2, opened=0, size=10_000_000, mime="application/zip")
    dl(4, r"C:\Users\player\Documents\report.pdf", ["https://school.example/report.pdf"], mime="application/pdf")
    # A long URL that spills to overflow pages.
    dl(5, r"C:\Users\player\Downloads\pack.mrpack", ["https://mods.example/download?" + "x" * 3000], mime="application/zip")
    # Many downloads: the table needs interior pages.
    for i in range(6, 406):
        dl(i, rf"C:\Users\player\Downloads\file-{i}.txt", [f"https://bulk.example/{i}"], mime="text/plain", opened=0)
    c.commit()
    c.close()


def firefox():
    path = fresh("firefox-places.sqlite")
    c = sqlite3.connect(path)
    c.execute("PRAGMA page_size=1024")
    c.execute("CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, visit_count INTEGER DEFAULT 0, last_visit_date INTEGER)")
    c.execute("CREATE TABLE moz_anno_attributes (id INTEGER PRIMARY KEY, name VARCHAR(32) UNIQUE NOT NULL)")
    c.execute("""CREATE TABLE moz_annos (id INTEGER PRIMARY KEY, place_id INTEGER NOT NULL, anno_attribute_id INTEGER, content LONGVARCHAR,
        flags INTEGER DEFAULT 0, expiration INTEGER DEFAULT 0, type INTEGER DEFAULT 0, dateAdded INTEGER DEFAULT 0, lastModified INTEGER DEFAULT 0)""")
    c.executemany("INSERT INTO moz_places(id,url,title) VALUES(?,?,?)", [(i, f"https://private.example/visit/{i}", f"visit {i}") for i in range(1, 4001)])
    c.execute("INSERT INTO moz_places(id,url,title) VALUES(4321,'https://cdn.example/LiquidBounce-b100.jar','dl')")
    c.execute("INSERT INTO moz_places(id,url,title) VALUES(5000,'https://cdn.example/notes.txt','dl')")
    c.execute("INSERT INTO moz_anno_attributes VALUES(1,'downloads/destinationFileURI'),(2,'downloads/metaData'),(3,'bookmarkProperties/description')")
    added = UNIX_2026_11_08_18 * 1_000_000
    c.execute("INSERT INTO moz_annos(place_id,anno_attribute_id,content,dateAdded) VALUES(4321,1,'file:///C:/Users/player/Downloads/LiquidBounce%20b100.jar',?)", (added,))
    c.execute("""INSERT INTO moz_annos(place_id,anno_attribute_id,content,dateAdded) VALUES(4321,2,'{"state":1,"endTime":1794160805000,"fileSize":4567890}',?)""", (added,))
    c.execute("INSERT INTO moz_annos(place_id,anno_attribute_id,content,dateAdded) VALUES(5000,1,'file:///D:/notes.txt',?)", (added + 1_000_000,))
    c.execute("""INSERT INTO moz_annos(place_id,anno_attribute_id,content,dateAdded) VALUES(5000,2,'{"state":3}',?)""", (added + 1_000_000,))
    c.execute("INSERT INTO moz_annos(place_id,anno_attribute_id,content,dateAdded) VALUES(17,3,'a bookmark note',?)", (added,))
    c.commit()
    c.close()


def wal():
    """Rows 1–100 in the database file; rows 101–150 and an update of row 7 only in the write-ahead log."""
    path = fresh("wal.sqlite")
    c = sqlite3.connect(path, isolation_level=None)
    c.execute("PRAGMA page_size=1024")
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT, n INTEGER, r REAL, b BLOB)")
    c.execute("BEGIN")
    for i in range(1, 101):
        c.execute("INSERT INTO t VALUES(?,?,?,?,?)", (i, f"base-{i}", i * 1000, i / 4, bytes([i % 256]) * 3))
    c.execute("COMMIT")
    c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    c.execute("PRAGMA wal_autocheckpoint=0")
    c.execute("BEGIN")
    for i in range(101, 151):
        c.execute("INSERT INTO t VALUES(?,?,?,?,?)", (i, f"wal-{i}", -i, -i / 8, None))
    c.execute("COMMIT")
    c.execute("UPDATE t SET name='changed-in-wal' WHERE id=7")
    # Copy while the connection still holds the log, as XIN SKAN sees a running browser's files.
    shutil.copyfile(path, path + ".db-copy")
    shutil.copyfile(path + "-wal", path + ".wal-copy")
    c.close()
    os.replace(path + ".db-copy", path)
    os.replace(path + ".wal-copy", path + "-wal")
    if os.path.exists(path + "-shm"):
        os.remove(path + "-shm")


def utf16():
    path = fresh("utf16.sqlite")
    c = sqlite3.connect(path)
    c.execute("PRAGMA encoding='UTF-16le'")
    c.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT)")
    c.execute("INSERT INTO t VALUES(1,'Игрок — читы.jar')")
    c.commit()
    c.close()


def drive():
    """A DriveFS metadata_sqlite_db (columns as read by DriveFS Sleuth), with the newest items only in the -wal."""
    path = fresh("drivefs-metadata_sqlite_db")
    c = sqlite3.connect(path, isolation_level=None)
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("""CREATE TABLE items (stable_id INTEGER PRIMARY KEY, id TEXT, trashed INTEGER, is_owner INTEGER, is_folder INTEGER,
        local_title TEXT, mime_type TEXT, file_size INTEGER, modified_date INTEGER, viewed_by_me_date INTEGER, shared_with_me_date INTEGER, proto BLOB)""")
    c.execute("CREATE TABLE stable_parents (item_stable_id INTEGER, parent_stable_id INTEGER, PRIMARY KEY (item_stable_id, parent_stable_id))")
    ms = UNIX_2026_11_08_18 * 1000
    rows = [
        (1, "root", 0, 1, 1, "My Drive", "application/vnd.google-apps.folder", 0, ms, 0, 0, None),
        (2, "f-mods", 0, 1, 1, "mods", "application/vnd.google-apps.folder", 0, ms, 0, 0, None),
        (3, "f-jar", 0, 1, 0, "Meteor Client 0.5.8.jar", "application/java-archive", 2_345_678, ms + 1000, ms + 60_000, 0, None),
        (4, "f-doc", 0, 1, 0, "homework.docx", "application/vnd.openxmlformats", 12_000, ms, 0, 0, None),
        (5, "f-old", 1, 0, 0, "old-loader.exe", "application/x-msdownload", 99_000, ms - 86_400_000, 0, 1, None),
    ]
    c.executemany("INSERT INTO items VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", rows)
    c.executemany("INSERT INTO stable_parents VALUES(?,?)", [(2, 1), (3, 2), (4, 1), (5, 1)])
    c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    c.execute("PRAGMA wal_autocheckpoint=0")
    c.execute("INSERT INTO items VALUES(6,'f-new',0,1,0,'pack.mrpack','application/zip',5000,?,0,0,NULL)", (ms + 5000,))
    c.execute("INSERT INTO stable_parents VALUES(6,2)")
    shutil.copyfile(path, path + ".db-copy")
    shutil.copyfile(path + "-wal", path + ".wal-copy")
    c.close()
    os.replace(path + ".db-copy", path)
    os.replace(path + ".wal-copy", path + "-wal")
    if os.path.exists(path + "-shm"):
        os.remove(path + "-shm")


os.makedirs(OUT, exist_ok=True)
chromium()
firefox()
wal()
utf16()
drive()
for f in sorted(os.listdir(OUT)):
    print(f, os.path.getsize(os.path.join(OUT, f)))
