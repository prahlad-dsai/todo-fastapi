import sqlite3
from fastapi import FastAPI, HTTPException, Request, status
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

app = FastAPI(title="To-Do List API with Database")
templates = Jinja2Templates(directory="templates")

def init_db():
    conn = sqlite3.connect("todos.db")
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS tasks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            task TEXT NOT NULL,
            completed INTEGER NOT NULL DEFAULT 0
        )
    """)
    conn.commit()
    conn.close()

init_db()

class TaskCreate(BaseModel):
    task: str

@app.get("/", response_class=HTMLResponse)
def read_root(request: Request):
    return templates.TemplateResponse(request=request, name="index.html")

@app.get("/tasks")
def view_tasks():
    conn = sqlite3.connect("todos.db")
    cursor = conn.cursor()
    cursor.execute("SELECT id, task, completed FROM tasks ORDER BY id ASC")
    rows = cursor.fetchall()
    conn.close()

    formatted_tasks = [
        {
            "number": i,
            "task": row[1],
            "completed": bool(row[2])
        }
        for i, row in enumerate(rows, start=1)
    ]
    return {"tasks": formatted_tasks}

@app.post("/tasks", status_code=status.HTTP_201_CREATED)
def add_task(payload: TaskCreate):
    if not payload.task.strip():
        raise HTTPException(status_code=400, detail="Task cannot be empty.")
    
    conn = sqlite3.connect("todos.db")
    cursor = conn.cursor()
    cursor.execute("INSERT INTO tasks (task, completed) VALUES (?, 0)", (payload.task.strip(),))
    conn.commit()
    conn.close()
    return {"message": "Task added!"}

@app.put("/tasks/{task_number}/complete")
def complete_task(task_number: int):
    conn = sqlite3.connect("todos.db")
    cursor = conn.cursor()
    cursor.execute("SELECT id FROM tasks")
    rows = cursor.fetchall()

    if task_number < 1 or task_number > len(rows):
        conn.close()
        raise HTTPException(status_code=400, detail="Invalid task number.")

    task_id = rows[task_number - 1][0]
    cursor.execute("UPDATE tasks SET completed = 1 WHERE id = ?", (task_id,))
    conn.commit()
    conn.close()
    return {"message": "Task marked as completed!"}

@app.delete("/tasks/{task_number}")
def remove_task(task_number: int):
    conn = sqlite3.connect("todos.db")
    cursor = conn.cursor()
    cursor.execute("SELECT id FROM tasks")
    rows = cursor.fetchall()

    if task_number < 1 or task_number > len(rows):
        conn.close()
        raise HTTPException(status_code=400, detail="Invalid task number.")

    task_id = rows[task_number - 1][0]
    cursor.execute("DELETE FROM tasks WHERE id = ?", (task_id,))
    conn.commit()
    conn.close()
    return {"message": "Removed successfully"}