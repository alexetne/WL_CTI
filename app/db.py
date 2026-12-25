from contextlib import contextmanager

from sqlalchemy import create_engine, event
from sqlalchemy.orm import DeclarativeBase, sessionmaker


class Base(DeclarativeBase):
    pass


engine = None
SessionLocal = sessionmaker(autoflush=False, expire_on_commit=False)


def init_db(url: str) -> None:
    global engine
    if engine is not None:
        engine.dispose()
    engine = create_engine(url, connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def _pragmas(dbapi_conn, _):
        # recette SQLAlchemy pour pysqlite : sans cela, pysqlite n'émet BEGIN qu'au
        # premier DML et le premier SAVEPOINT devient la transaction externe.
        dbapi_conn.isolation_level = None
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA foreign_keys=ON")
        cur.execute("PRAGMA busy_timeout=5000")
        cur.close()

    @event.listens_for(engine, "begin")
    def _begin(conn):
        conn.exec_driver_sql("BEGIN IMMEDIATE")

    from app import models  # noqa: F401  (enregistre les tables)
    Base.metadata.create_all(engine)
    SessionLocal.configure(bind=engine)


def get_db():
    session = SessionLocal()
    try:
        yield session
    finally:
        # BEGIN IMMEDIATE : toute lecture tient le verrou d'écriture, on le libère toujours
        session.rollback()
        session.close()


@contextmanager
def session_scope():
    session = SessionLocal()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
