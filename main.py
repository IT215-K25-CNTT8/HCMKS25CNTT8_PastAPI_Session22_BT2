import os
from datetime import datetime, timedelta, timezone
from typing import Optional

import jwt
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, Header, status
from passlib.context import CryptContext
from pydantic import BaseModel

# 1. Tải cấu hình từ file .env
load_dotenv()
SECRET_KEY = os.getenv("MEDCARE_SECRET_KEY", "default_secret_key")
ALGORITHM = os.getenv("ALGORITHM", "HS256")
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", 20))

# 2. Khởi tạo FastAPI và Cấu hình mã hóa Bcrypt
app = FastAPI(title="MedCare E-Prescription Authentication System")
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# Mô phỏng Cơ sở dữ liệu lưu trong RAM
db_users = {}

# --- SCHEMAS (Pydantic Models) ---
class RegisterRequest(BaseModel):
    username: str
    password: str
    role: str  # Chỉ chấp nhận "doctor" hoặc "pharmacist"

class LoginRequest(BaseModel):
    username: str
    password: str

class PrescriptionRequest(BaseModel):
    patient_name: str
    diagnosis: str
    medications: str


# --- HELPER FUNCTIONS (Hàm phụ trợ) ---
def hash_password(password: str) -> str:
    """Băm mật khẩu bằng Bcrypt"""
    return pwd_context.hash(password)

def verify_password(plain_password: str, hashed_password: str) -> bool:
    """So khớp mật khẩu với mã băm Bcrypt"""
    return pwd_context.verify(plain_password, hashed_password)

def create_access_token(data: dict) -> str:
    """Tạo JWT với thông tin sub, role, iat, exp"""
    to_encode = data.copy()
    now = datetime.now(timezone.utc)
    expire = now + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    
    to_encode.update({
        "iat": int(now.timestamp()),
        "exp": int(expire.timestamp())
    })
    
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

def get_current_user_payload(authorization: Optional[str] = Header(None)) -> dict:
    """Middleware/Dependency kiểm tra và giải mã Bearer Token"""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Header Authorization không hợp lệ hoặc bị thiếu"
        )
    
    token = authorization.split(" ")[1]
    
    try:
        # Tự động kiểm tra Signature và Hạn sử dụng (exp)
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token đã hết hạn"
        )
    except jwt.PyJWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token không hợp lệ hoặc chữ ký bị giả mạo"
        )


# --- API ENDPOINTS ---

# Phần 1: Đăng ký tài khoản
@app.post("/api/v1/medical/register", status_code=status.HTTP_201_CREATED)
def register(user_data: RegisterRequest):
    if user_data.role not in ["doctor", "pharmacist"]:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Vai trò (role) phải là 'doctor' hoặc 'pharmacist'"
        )
    
    if user_data.username in db_users:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Tên tài khoản đã tồn tại"
        )
    
    # Hash mật khẩu bằng Bcrypt trước khi lưu
    hashed_pwd = hash_password(user_data.password)
    db_users[user_data.username] = {
        "username": user_data.username,
        "password": hashed_pwd,
        "role": user_data.role
    }
    
    return {"message": f"Đăng ký thành công tài khoản cho {user_data.role}"}


# Phần 2 & 3: Đăng nhập & Tạo JWT Access Token
@app.post("/api/v1/medical/login")
def login(credentials: LoginRequest):
    user = db_users.get(credentials.username)
    
    # Kiểm tra tồn tại và so khớp mật khẩu bằng bcrypt
    if not user or not verify_password(credentials.password, user["password"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Thông tin đăng nhập không chính xác"
        )
    
    # Tạo JWT Access Token
    token_data = {
        "sub": user["username"],
        "role": user["role"]
    }
    access_token = create_access_token(token_data)
    
    return {
        "access_token": access_token,
        "token_type": "bearer"
    }


# Phần 4: API Ký đơn thuốc (Chỉ dành cho Bác sĩ)
@app.post("/api/v1/prescriptions", status_code=status.HTTP_201_CREATED)
def create_prescription(
    prescription: PrescriptionRequest,
    payload: dict = Depends(get_current_user_payload)
):
    if payload.get("role") != "doctor":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Chỉ bác sĩ (doctor) mới có quyền ký cấp đơn thuốc"
        )
    
    return {
        "message": "Tạo đơn thuốc điện tử thành công",
        "created_by": payload.get("sub"),
        "data": prescription
    }


# Phần 4: API Xem đơn thuốc (Cho cả Bác sĩ & Dược sĩ)
@app.get("/api/v1/prescriptions/view")
def view_prescriptions(payload: dict = Depends(get_current_user_payload)):
    role = payload.get("role")
    
    if role not in ["doctor", "pharmacist"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Bạn không có quyền truy cập dữ liệu đơn thuốc"
        )
    
    return {
        "message": "Truy cập danh sách đơn thuốc thành công",
        "user": payload.get("sub"),
        "role": role,
        "prescriptions": [
            {"id": 1, "patient": "Nguyen Van A", "medication": "Paracetamol 500mg"},
            {"id": 2, "patient": "Tran Thi B", "medication": "Amoxicillin 500mg"}
        ]
    }