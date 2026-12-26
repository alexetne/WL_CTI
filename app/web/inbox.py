"""Page « À traiter » : expirations proches, revues dues, escalades (todo_for)."""
from fastapi import APIRouter, Depends, Request

from app.config import Settings, get_settings
from app.db import get_db
from app.models import User
from app.services import entries as svc
from app.web.deps import current_user, render
from app.web.entries import build_rows, extend_options, page_context

router = APIRouter()


@router.get("/todo")
def todo(request: Request, user: User = Depends(current_user), db=Depends(get_db),
         settings: Settings = Depends(get_settings)):
    data = svc.todo_for(db, user, settings)
    blocks = {name: build_rows(db, user, data[name], settings)
              for name in ("expiring", "reviews", "escalations")}
    ctx = {**page_context(db, user, settings, count=data["count"]), **blocks,
           "extend_options": extend_options(user)}
    db.commit()
    return render(request, "todo.html", ctx)
