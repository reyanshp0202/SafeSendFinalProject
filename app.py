"""Transaction approval service with email-safe approval and blocking links."""

import uuid
from datetime import datetime, timedelta
from typing import Generator, Optional

from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import Column, DateTime, Float, String, create_engine
from sqlalchemy.orm import Session, declarative_base, sessionmaker

DATABASE_URL = "sqlite:///./transactions.db"
EXPIRY_MINUTES = 15

engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


class Transaction(Base):
    __tablename__ = "transactions"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    sender_name = Column(String, nullable=False)
    amount = Column(Float, nullable=False)
    status = Column(String, default="PENDING", nullable=False)
    token = Column(String, default=lambda: str(uuid.uuid4()), nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


Base.metadata.create_all(bind=engine)


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


app = FastAPI(title="Transaction Approval Service", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Restrict this to your frontend's URL before production.
    allow_methods=["*"],
    allow_headers=["*"],
)


class TransactionCreate(BaseModel):
    sender_name: str = Field(min_length=1, max_length=255)
    amount: float = Field(gt=0)


def get_txn_or_404(db: Session, txn_id: str) -> Transaction:
    txn = db.query(Transaction).filter(Transaction.id == txn_id).first()
    if not txn:
        raise HTTPException(status_code=404, detail="Transaction not found")
    return txn


def auto_expire(txn: Transaction, db: Session) -> Transaction:
    """Expire an unresolved transaction once its approval window has passed."""
    if txn.status == "PENDING" and datetime.utcnow() - txn.created_at > timedelta(minutes=EXPIRY_MINUTES):
        txn.status = "EXPIRED"
        db.commit()
        db.refresh(txn)
    return txn


def html_page(title: str, message: str, color: str) -> str:
    return f"""
    <!doctype html>
    <html lang=\"en\">
      <head><meta charset=\"utf-8\"><title>{title}</title></head>
      <body style=\"font-family:-apple-system,BlinkMacSystemFont,sans-serif;text-align:center;margin-top:80px;\">
        <h1 style=\"color:{color};\">{message}</h1>
        <p style=\"color:#666;\">You can close this window.</p>
      </body>
    </html>
    """


def serialize(txn: Transaction) -> dict:
    return {
        "id": txn.id,
        "sender_name": txn.sender_name,
        "amount": txn.amount,
        "status": txn.status,
        "created_at": txn.created_at.isoformat(),
    }


@app.post("/api/transactions", status_code=201)
def create_transaction(payload: TransactionCreate, db: Session = Depends(get_db)) -> dict:
    """Create a pending transaction and return credentials for email action links."""
    txn = Transaction(sender_name=payload.sender_name, amount=payload.amount)
    db.add(txn)
    db.commit()
    db.refresh(txn)
    return {**serialize(txn), "token": txn.token}


def validate_token(txn: Transaction, token: Optional[str]) -> None:
    # Require a token so email-preview bots and guessed URLs cannot action a transaction.
    if not token or txn.token != token:
        raise HTTPException(status_code=403, detail="Invalid or missing token")


@app.get("/api/approve", response_class=HTMLResponse)
def approve_transaction(
    id: str = Query(...), token: Optional[str] = Query(None), db: Session = Depends(get_db)
) -> str:
    txn = auto_expire(get_txn_or_404(db, id), db)
    validate_token(txn, token)
    if txn.status in {"EXPIRED", "BLOCKED"}:
        return html_page("Unavailable", f"This transaction is {txn.status.lower()} and can no longer be approved.", "#666")
    if txn.status == "APPROVED":
        return html_page("Already approved", "This transaction was already approved.", "green")
    txn.status = "APPROVED"
    db.commit()
    return html_page("Approved", "✅ Transaction Approved Successfully", "green")


@app.get("/api/block", response_class=HTMLResponse)
def block_transaction(
    id: str = Query(...), token: Optional[str] = Query(None), db: Session = Depends(get_db)
) -> str:
    txn = auto_expire(get_txn_or_404(db, id), db)
    validate_token(txn, token)
    if txn.status == "EXPIRED":
        return html_page("Expired", "This transaction has already expired.", "#666")
    if txn.status == "APPROVED":
        return html_page("Already approved", "An approved transaction cannot be blocked.", "#666")
    if txn.status == "BLOCKED":
        return html_page("Already blocked", "This transaction was already blocked.", "red")
    txn.status = "BLOCKED"
    db.commit()
    return html_page("Blocked", "🚫 Transaction Safely Blocked", "red")


@app.get("/api/status")
def get_status(id: str = Query(...), db: Session = Depends(get_db)) -> JSONResponse:
    txn = auto_expire(get_txn_or_404(db, id), db)
    return JSONResponse(serialize(txn))


@app.get("/api/transactions")
def list_transactions(db: Session = Depends(get_db)) -> list[dict]:
    txns = db.query(Transaction).order_by(Transaction.created_at.desc()).all()
    return [serialize(auto_expire(txn, db)) for txn in txns]


@app.get("/dashboard", response_class=HTMLResponse)
def dashboard(db: Session = Depends(get_db)) -> str:
    txns = db.query(Transaction).order_by(Transaction.created_at.desc()).all()
    rows = "".join(
        f"<tr><td>{t.id[:8]}…</td><td>{t.sender_name}</td><td>${t.amount:,.2f}</td>"
        f"<td><span class=\"badge {t.status.lower()}\">{t.status}</span></td>"
        f"<td>{t.created_at.strftime('%Y-%m-%d %H:%M:%S')}</td></tr>"
        for txn in txns
        for t in [auto_expire(txn, db)]
    ) or "<tr><td colspan=\"5\">No transactions yet.</td></tr>"
    return f"""<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">
    <meta http-equiv=\"refresh\" content=\"5\"><title>Transaction Dashboard</title>
    <style>body{{font-family:-apple-system,sans-serif;margin:40px;background:#fafafa}}table{{width:100%;border-collapse:collapse;background:white;box-shadow:0 1px 3px #ddd}}th,td{{padding:12px 16px;text-align:left;border-bottom:1px solid #eee}}th{{background:#f5f5f5}}.badge{{padding:4px 10px;border-radius:12px;font-size:12px;font-weight:600}}.pending{{background:#fff3cd;color:#856404}}.approved{{background:#d4edda;color:#155724}}.blocked{{background:#f8d7da;color:#721c24}}.expired{{background:#e2e3e5;color:#383d41}}</style>
    </head><body><h1>Transaction Dashboard</h1><p style=\"color:#888\">Auto-refreshes every 5 seconds</p>
    <table><tr><th>ID</th><th>Sender</th><th>Amount</th><th>Status</th><th>Created</th></tr>{rows}</table></body></html>"""


@app.get("/")
def root() -> dict:
    return {"message": "Transaction Approval Service is running", "docs": "/docs", "dashboard": "/dashboard"}


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("app:app", host="127.0.0.1", port=8000, reload=True)
