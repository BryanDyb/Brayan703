from datetime import date
from sqlalchemy import Column, Integer, String, ForeignKey, Numeric, Date
from sqlalchemy.orm import relationship
from db import engine, Base

class Usuario(Base):
    __tablename__ = "usuario"
    id = Column(Integer, primary_key=True, autoincrement=True)
    username = Column(String(50), unique=True, nullable=False)
    password = Column(String(200), nullable=False)
    rol = Column(String(20), nullable=False, default="usuario")

    ventas = relationship("Venta", back_populates="usuario", cascade="all, delete-orphan")

class Venta(Base):
    __tablename__ = "ventas"
    id = Column(Integer, primary_key=True, autoincrement=True)
    fecha = Column(Date, nullable=False, default=date.today)
    concepto = Column(String(100), nullable=False)
    monto = Column(Numeric(10, 2), nullable=False)
    username_id = Column(Integer, ForeignKey("usuario.id", ondelete="CASCADE"), nullable=False)

    usuario = relationship("Usuario", back_populates="ventas")

if __name__ == "__main__":
    Base.metadata.create_all(bind=engine)
    print("Tablas OK")
