import os
import time
from typing import List
from fastapi import FastAPI, HTTPException, status
from pydantic import BaseModel
import httpx
import uvicorn

app = FastAPI(title="Order Service", version="1.0.0")

PRIMARY_PAYMENT_URL = os.getenv("PRIMARY_PAYMENT_URL", "http://payment-service:8000")

orders_db = []

class CreateOrderRequest(BaseModel):
    item_id: str
    quantity: int = 1
    price: float = 100.0

class OrderResponse(BaseModel):
    order_id: str
    item_id: str
    quantity: int
    total_amount: float
    status: str
    payment_processed_by: str
    created_at: float

@app.get("/health")
def health_check():
    return {
        "service": "order-service",
        "status": "healthy"
    }

@app.get("/orders", response_model=List[OrderResponse])
def get_orders():
    return orders_db[-5:]  # Return last 5 orders (~1KB payload)

@app.get("/orders/export")
def export_orders():
    """
    Büyük Yanıt Simülasyon Uç Noktası (Veri Sızdırma / Exfiltration Testi):
    Zararsız sentetik sipariş dökümü döner (~35KB - 45KB boyut).
    """
    records = [
        {
            "order_id": f"export-record-{i}",
            "customer_id": f"cust-hash-{i * 13}",
            "item_id": f"item-sku-{i % 20}",
            "amount": round(149.90 + (i * 2.5), 2),
            "signature": "SHA256:d8e8fca2dc0f896fd7cb4cb0031ba249" + ("A" * 120)
        }
        for i in range(150)
    ]
    return {
        "status": "success",
        "export_timestamp": time.time(),
        "total_records": len(records),
        "data": records
    }

@app.post("/orders", response_model=OrderResponse)
def create_order(req: CreateOrderRequest):
    order_id = f"ord-{int(time.time()*1000)}"
    total_amount = req.price * req.quantity

    # Forward payment request to payment service
    try:
        with httpx.Client(timeout=3.0) as client:
            resp = client.post(
                f"{PRIMARY_PAYMENT_URL}/pay",
                json={
                    "order_id": order_id,
                    "amount": total_amount,
                    "currency": "TRY"
                }
            )
            if resp.status_code != 200:
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    detail=f"Payment service rejected transaction: {resp.text}"
                )
            pay_data = resp.json()
    except httpx.RequestError as e:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Payment service unreachable at {PRIMARY_PAYMENT_URL}: {str(e)}"
        )

    order_record = OrderResponse(
        order_id=order_id,
        item_id=req.item_id,
        quantity=req.quantity,
        total_amount=total_amount,
        status="completed",
        payment_processed_by=pay_data.get("processed_by", "unknown"),
        created_at=time.time()
    )
    orders_db.append(order_record)
    return order_record

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)
