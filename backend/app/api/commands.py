from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import CommandRecord, User
from ..security import current_user
from .common import get_engagement, iso

router = APIRouter(prefix="/api", tags=["commands"])


def cmd_dict(c: CommandRecord, full: bool = True) -> dict:
    return {
        "id": c.id, "source_file_id": c.source_file_id, "computer_id": c.computer_id, "operator": c.operator,
        "shell_host": c.shell_host, "shell_user": c.shell_user, "cwd": c.cwd, "prompt_kind": c.prompt_kind,
        "target": c.target, "command": c.command, "output": c.output if full else None,
        "output_lines": (c.output or "").count("\n") + (1 if c.output else 0),
        "ts": iso(c.ts), "ts_precision": c.ts_precision, "line_no": c.line_no,
    }


@router.get("/engagements/{eid}/commands")
def list_commands(eid: int, q: str = "", computer_id: int | None = None, operator: str | None = None,
                  source_file_id: int | None = None, include_output: bool = False, limit: int = 500,
                  offset: int = 0, _: User = Depends(current_user), db: Session = Depends(get_db)):
    get_engagement(db, eid)
    stmt = select(CommandRecord).where(CommandRecord.engagement_id == eid)
    if q:
        like = f"%{q.lower()}%"
        stmt = stmt.where(or_(func.lower(CommandRecord.command).like(like), func.lower(CommandRecord.output).like(like)))
    if computer_id:
        stmt = stmt.where(CommandRecord.computer_id == computer_id)
    if operator:
        stmt = stmt.where(CommandRecord.operator == operator)
    if source_file_id:
        stmt = stmt.where(CommandRecord.source_file_id == source_file_id)
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    rows = db.scalars(stmt.order_by(CommandRecord.ts, CommandRecord.id).offset(offset).limit(min(limit, 5000))).all()
    return {"total": total, "items": [cmd_dict(c, include_output) for c in rows]}


@router.get("/commands/{cid}")
def get_command(cid: int, _: User = Depends(current_user), db: Session = Depends(get_db)):
    c = db.get(CommandRecord, cid)
    from fastapi import HTTPException

    if not c:
        raise HTTPException(404, "Not found")
    return cmd_dict(c)
