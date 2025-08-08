from fastapi import FastAPI, Depends, HTTPException, status, Form
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
from jose import JWTError, jwt
from typing import List, Annotated
from dotenv import load_dotenv
import os
from .database import Base, engine, get_db
from .schemas.user import UserCreate, UserOut
from .schemas.task import TaskCreate, TaskUpdate, TaskOut
from .crud.user import create_user, get_user_by_email
from .crud.task import create_task, get_tasks, update_task, delete_task
from .utils.auth import verify_password, create_access_token
from .models.user import User as UserModel
from fastapi.security import OAuth2PasswordBearer
from typing import cast

load_dotenv()


JWT_SECRET = cast(str, os.getenv("JWT_SECRET"))
JWT_ALGORITHM = cast(str, os.getenv("JWT_ALGORITHM"))

if not JWT_SECRET or not JWT_ALGORITHM:
    raise ValueError("JWT_SECRET and/or JWT_ALGORITHM is missing in environment variables.")

app = FastAPI()
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="signin")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000"], 
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

Base.metadata.create_all(bind=engine)

def get_current_user(
    token: Annotated[str, Depends(oauth2_scheme)],
    db: Session = Depends(get_db)
) -> UserModel:
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        email = payload.get("sub")
        if not email or not isinstance(email, str):
            raise HTTPException(status_code=401, detail="Invalid token")
        user = get_user_by_email(db, email)
        if not user:
            raise HTTPException(status_code=401, detail="User not found")
        return user
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid token")
    
@app.post("/signup", response_model=UserOut)
def signup(user: UserCreate, db: Session = Depends(get_db)):
    db_user = get_user_by_email(db, user.email)
    if db_user:
        raise HTTPException(status_code=400, detail="Email already registered")
    return create_user(db, user)

@app.post("/signin")
def signin(
    email: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db)
):
    user = get_user_by_email(db, email)
    if not user or not verify_password(password, user.hashed_password):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    token = create_access_token(data={"sub": user.email})
    return {"access_token": token, "token_type": "bearer"}

@app.post("/tasks", response_model=TaskOut)
def create_task_endpoint(
    task: TaskCreate,
    current_user: UserModel = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    return create_task(db, task, current_user.id)

@app.get("/tasks", response_model=List[TaskOut])
def get_tasks_endpoint(
    current_user: UserModel = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    return get_tasks(db, current_user.id)

@app.put("/tasks/{task_id}", response_model=TaskOut)
def update_task_endpoint(
    task_id: int,
    task: TaskUpdate,
    current_user: UserModel = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    updated_task = update_task(db, task_id, task, current_user.id)
    if not updated_task:
        raise HTTPException(status_code=404, detail="Task not found")
    return updated_task

@app.delete("/tasks/{task_id}")
def delete_task_endpoint(
    task_id: int,
    current_user: UserModel = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    deleted_task = delete_task(db, task_id, current_user.id)
    if not deleted_task:
        raise HTTPException(status_code=404, detail="Task not found")
    return {"detail": "Task deleted"}
