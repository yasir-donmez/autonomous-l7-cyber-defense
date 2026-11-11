import os
import time
from fastapi import FastAPI
from pydantic import BaseModel
import uvicorn

SERVICE_NAME = os.getenv("SERVICE_NAME", "payment-service")

app = FastAPI(title="Payment Service", version="1.0.0")

class PaymentRequest(BaseModel):
    order_id: str
    amount: float
    currency: str = "TRY"

class PaymentResponse(BaseModel):
    payment_id: str
    order_id: str
    status: str
    processed_by: str

@app.get("/health")
def health_check():
    return {
        "service": SERVICE_NAME,
        "status": "healthy"
    }

@app.post("/pay", response_model=PaymentResponse)
def process_payment(req: PaymentRequest):
    return PaymentResponse(
        payment_id=f"pay-{int(time.time()*1000)}",
        order_id=req.order_id,
        status="completed",
        processed_by=SERVICE_NAME
    )

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)
