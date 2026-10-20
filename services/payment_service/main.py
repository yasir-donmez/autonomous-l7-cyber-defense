import os
import time
from fastapi import FastAPI, HTTPException, status
from pydantic import BaseModel
import uvicorn

SERVICE_NAME = os.getenv("SERVICE_NAME", "payment-service")
IS_BACKUP = os.getenv("IS_BACKUP", "false").lower() == "true"

app = FastAPI(title=f"Payment Service ({'Backup' if IS_BACKUP else 'Primary'})", version="1.0.0")

# In-memory chaos test state
chaos_state = {
    "is_failing": False,
    "latency_seconds": 0.0
}

class PaymentRequest(BaseModel):
    order_id: str
    amount: float
    currency: str = "TRY"

class PaymentResponse(BaseModel):
    payment_id: str
    order_id: str
    status: str
    processed_by: str
    is_backup: bool

@app.get("/health")
def health_check():
    # If chaos failure is active, health check fails (simulate unhealthy service)
    if chaos_state["is_failing"]:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Service is unhealthy (chaos test injected)"
        )
    
    # If latency is injected, sleep to simulate high response delay
    if chaos_state["latency_seconds"] > 0:
        time.sleep(chaos_state["latency_seconds"])

    return {
        "service": SERVICE_NAME,
        "status": "healthy",
        "is_backup": IS_BACKUP
    }

@app.post("/pay", response_model=PaymentResponse)
def process_payment(req: PaymentRequest):
    if chaos_state["is_failing"]:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Payment processing failed (chaos injected)"
        )

    if chaos_state["latency_seconds"] > 0:
        time.sleep(chaos_state["latency_seconds"])

    return PaymentResponse(
        payment_id=f"pay-{int(time.time()*1000)}",
        order_id=req.order_id,
        status="completed",
        processed_by=SERVICE_NAME,
        is_backup=IS_BACKUP
    )

# Chaos control endpoints for Self-Healing experiments (E7)
@app.post("/chaos/fail")
def set_failure(enable: bool = True):
    chaos_state["is_failing"] = enable
    return {"message": f"Chaos failure set to {enable}", "chaos_state": chaos_state}

@app.post("/chaos/latency")
def set_latency(seconds: float = 0.0):
    chaos_state["latency_seconds"] = seconds
    return {"message": f"Latency set to {seconds}s", "chaos_state": chaos_state}

@app.get("/chaos/status")
def get_chaos_status():
    return chaos_state

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)
