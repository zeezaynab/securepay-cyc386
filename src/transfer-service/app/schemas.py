"""Request/response schemas. Strict allow-list validation on everything that comes in."""
import unicodedata
from datetime import datetime
from decimal import Decimal
from typing import Annotated
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

Money = Annotated[Decimal, Field(gt=Decimal("0"), max_digits=9, decimal_places=2)]


class TransferCreate(BaseModel):
    # extra="forbid" blocks mass-assignment (e.g. sending "status" or "from_account_id")
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    to_account_id: UUID
    amount: Money
    memo: str = Field(default="", max_length=140)

    @field_validator("memo")
    @classmethod
    def no_control_chars(cls, v: str) -> str:
        # printable text only: rejects NUL, newlines (log injection), and other control chars.
        # NOTE: '%' is allowed on purpose - the receipt-renderer demo (Tue) must
        # handle format-string input safely itself (defense in depth).
        if any(unicodedata.category(ch).startswith("C") for ch in v):
            raise ValueError("memo contains control characters")
        return v


class AccountOut(BaseModel):
    id: str
    owner_username: str
    balance: str


class TransferOut(BaseModel):
    id: str
    from_account_id: str
    to_account_id: str
    amount: str
    memo: str
    status: str
    created_at: datetime


class TransferList(BaseModel):
    items: list[TransferOut]
    limit: int
    offset: int


def cents_to_str(cents: int) -> str:
    return f"{Decimal(cents) / 100:.2f}"
