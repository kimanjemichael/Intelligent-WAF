import sqlite3,json,threading
class Store:
    def __init__(self,path,retention=10000):
        self.lock=threading.Lock();self.retention=retention
        self.db=sqlite3.connect(path,check_same_thread=False)
        self.db.execute('PRAGMA journal_mode=WAL')
        self.db.execute('CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY, id TEXT UNIQUE, payload TEXT NOT NULL)')
        self.db.execute('CREATE TABLE IF NOT EXISTS reviews (seq INTEGER PRIMARY KEY, event_id TEXT, label TEXT, note TEXT, at TEXT)');self.db.commit()
    def add(self,event):
        with self.lock:
            self.db.execute('INSERT INTO events(id,payload) VALUES (?,?)',(event['id'],json.dumps(event)))
            self.db.execute('DELETE FROM events WHERE seq <= (SELECT COALESCE(MAX(seq),0)-? FROM events)',(self.retention,))
            self.db.execute('DELETE FROM reviews WHERE event_id NOT IN (SELECT id FROM events)')
            self.db.commit()
    def finish(self,id,status,total_ms):
        with self.lock:
            row=self.db.execute('SELECT payload FROM events WHERE id=?',(id,)).fetchone()
            if row:
                e=json.loads(row[0]);e.update(status=status,total_ms=total_ms)
                self.db.execute('UPDATE events SET payload=? WHERE id=?',(json.dumps(e),id));self.db.commit()
    def events(self,limit=100):
        with self.lock:return [json.loads(r[0]) for r in self.db.execute('SELECT payload FROM events ORDER BY seq DESC LIMIT ?',(limit,))]
    def review(self,id,label,note,at):
        with self.lock:
            if not self.db.execute('SELECT 1 FROM events WHERE id=?',(id,)).fetchone():return False
            self.db.execute('INSERT INTO reviews(event_id,label,note,at) VALUES (?,?,?,?)',(id,label,note,at));self.db.commit();return True
    def reviews(self):
        with self.lock:return [dict(zip(['event_id','label','note','at'],r)) for r in self.db.execute('SELECT event_id,label,note,at FROM reviews ORDER BY seq DESC LIMIT 1000')]
    def close(self):self.db.close()
