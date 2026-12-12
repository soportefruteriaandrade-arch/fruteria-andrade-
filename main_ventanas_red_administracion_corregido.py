import os
import sys
import json
import random
import hashlib
import hmac
import sqlite3
import subprocess

import ctypes

# Desvincula el proceso de la consola de Windows para que no quede
# una ventana CMD asociada a la aplicación. Para evitar incluso el destello
# inicial, ejecutar los archivos .py con pythonw.exe.
if sys.platform == "win32":
    try:
        ctypes.windll.kernel32.FreeConsole()
    except Exception:
        pass

# Evita que los comandos auxiliares de Windows muestren ventanas de consola.
_SUBPROCESS_CREATIONFLAGS = getattr(subprocess, "CREATE_NO_WINDOW", 0)
import shutil
import unicodedata
import urllib.parse
import socket
import time
import base64
import uuid
import re
import smtplib
import ssl
import threading
import shutil
from email.message import EmailMessage
from pathlib import Path
from datetime import datetime, timedelta

try:
    from red_db_client import (
        conectar_remoto, enviar_heartbeat, obtener_estado_red,
        obtener_configuracion_compartida, guardar_configuracion_compartida,
        obtener_preferencia_camaras, guardar_preferencia_camaras,
        sincronizar_asistencias_pendientes
    )
except ImportError:
    conectar_remoto = None
    enviar_heartbeat = None
    obtener_estado_red = None
    obtener_configuracion_compartida = None
    guardar_configuracion_compartida = None
    obtener_preferencia_camaras = None
    guardar_preferencia_camaras = None
    sincronizar_asistencias_pendientes = None

from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout,
    QHBoxLayout, QGridLayout, QLabel, QLineEdit,
    QPushButton, QComboBox, QMessageBox, QFrame,
    QDialog, QScrollArea, QTableWidget, QTableWidgetItem,
    QHeaderView, QAbstractItemView, QTabWidget, QFormLayout,
    QInputDialog, QDialogButtonBox, QTextEdit, QCheckBox, QTimeEdit, QSpinBox,
    QSizePolicy, QFileDialog, QListView
)
from PySide6.QtCore import Qt, QTimer, QPropertyAnimation, QEasingCurve, QObject, QEvent, QTime, QPoint
from PySide6.QtWidgets import QGraphicsOpacityEffect
from PySide6.QtGui import QColor, QPixmap, QPainter, QImage, QPalette

try:
    import cv2
except ImportError:
    cv2 = None

try:
    import face_recognition
except ImportError:
    face_recognition = None


# ==========================================
# CLAVE MAESTRA Y SEGURIDAD DE CARPETA
# ==========================================

CLAVE_MAESTRA_CARPETA = "Fandrade77"
HASH_CLAVE_MAESTRA = hashlib.sha256(CLAVE_MAESTRA_CARPETA.encode("utf-8")).hexdigest()


def obtener_ruta_base():
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def obtener_nombre_sucursal():
    """Lee el nombre de sucursal de red_config.json para identificar los reportes."""
    try:
        ruta = obtener_ruta_base() / "red_config.json"
        datos = json.loads(ruta.read_text(encoding="utf-8"))
        nombre = str(datos.get("branch_name", "")).strip()
        if nombre:
            return nombre
    except Exception:
        pass
    return "Frutería Andrade"


def obtener_carpeta_datos():
    """Carpeta local junto al programa donde se guardan todos los datos y TXT."""
    carpeta = obtener_ruta_base() / "datos_fruteria_andrade"
    carpeta.mkdir(parents=True, exist_ok=True)
    return carpeta


def _aplicar_proteccion_so(carpeta: Path, bloquear: bool):
    """Aplica o retira atributos de protección del SO (Windows) sobre la carpeta de datos."""
    if os.name != "nt":
        return
    try:
        if bloquear:
            subprocess.run(
                ["attrib", "+h", "+s", "+r", str(carpeta)],
                capture_output=True, text=True, check=False, creationflags=_SUBPROCESS_CREATIONFLAGS
            )
            subprocess.run(
                ["icacls", str(carpeta), "/deny", "Everyone:(D,DC)"],
                capture_output=True, text=True, check=False, creationflags=_SUBPROCESS_CREATIONFLAGS
            )
        else:
            subprocess.run(
                ["icacls", str(carpeta), "/remove:d", "Everyone"],
                capture_output=True, text=True, check=False, creationflags=_SUBPROCESS_CREATIONFLAGS
            )
            subprocess.run(
                ["attrib", "-h", "-s", "-r", str(carpeta)],
                capture_output=True, text=True, check=False, creationflags=_SUBPROCESS_CREATIONFLAGS
            )
    except Exception:
        pass


def asegurar_candado_carpeta():
    """Crea/verifica el archivo de control de acceso y bloquea borrado externo."""
    carpeta = obtener_carpeta_datos()
    archivo_candado = carpeta / ".candado_seguridad.json"
    if not archivo_candado.exists():
        datos = {
            "sistema": "Frutería Andrade",
            "protegido": True,
            "hash_clave": HASH_CLAVE_MAESTRA,
            "ultima_verificacion": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }
        archivo_candado.write_text(json.dumps(datos, indent=2), encoding="utf-8")
    _aplicar_proteccion_so(carpeta, bloquear=True)


def verificar_clave_maestra(clave_ingresada: str) -> bool:
    if not clave_ingresada:
        return False
    h = hashlib.sha256(clave_ingresada.strip().encode("utf-8")).hexdigest()
    return h == HASH_CLAVE_MAESTRA


def solicitar_clave_maestra(parent=None, motivo="realizar esta acción protegida") -> bool:
    """Solicita la clave Fandrade77 para acciones sensibles como eliminar datos."""
    clave, ok = QInputDialog.getText(
        parent,
        "Seguridad - Clave de eliminación requerida",
        f"Se requiere la clave para {motivo}:",
        QLineEdit.Password
    )
    if not ok:
        return False
    if verificar_clave_maestra(clave):
        return True
    QMessageBox.critical(
        parent,
        "Clave incorrecta",
        "La clave ingresada es incorrecta."
    )
    return False


# ==========================================
# GESTOR GLOBAL DE VENTANAS (CIERRA LAS DEMÁS)
# ==========================================

_VENTANA_ACTIVA = None


def enfocar_ventana_inventario():
    """Si una ventana de inventario ya existe, la trae al frente sin duplicarla."""
    try:
        app = QApplication.instance()
        if app is None:
            return False
        for ventana in app.topLevelWidgets():
            if not ventana.isVisible():
                continue
            titulo = str(ventana.windowTitle() or "").casefold()
            clase = type(ventana).__name__.casefold()
            if "inventario" in titulo or "inventario" in clase:
                if ventana.isMinimized():
                    ventana.showNormal()
                ventana.raise_()
                ventana.activateWindow()
                return True
    except RuntimeError:
        pass
    return False


def abrir_ventana_exclusiva(nueva_ventana, maximizar=True):
    """
    Cambia de ventana sin dejar al programa temporalmente sin una ventana válida.
    La ventana anterior se cierra después de que Qt haya tenido oportunidad de
    mostrar y pintar la nueva ventana.
    """
    global _VENTANA_ACTIVA

    app = QApplication.instance()
    if app is None:
        raise RuntimeError("No existe una instancia activa de QApplication.")

    # Capturar las ventanas anteriores antes de mostrar la nueva.
    anteriores = [
        w for w in app.topLevelWidgets()
        if w is not nueva_ventana
        and isinstance(w, QMainWindow)
        and w.isVisible()
    ]

    # La referencia global mantiene viva la ventana mientras exista la aplicación.
    _VENTANA_ACTIVA = nueva_ventana
    nueva_ventana.setProperty("_cerrando_por_navegacion", False)

    if maximizar:
        nueva_ventana.showMaximized()
    else:
        nueva_ventana.show()

    nueva_ventana.raise_()
    nueva_ventana.activateWindow()

    def finalizar_transicion():
        # Si la ventana nueva no llegó a mostrarse, conservar la anterior.
        if not nueva_ventana.isVisible():
            return

        for anterior in anteriores:
            try:
                if anterior is nueva_ventana or not anterior.isVisible():
                    continue

                # Evita que closeEvent navegue de regreso al inicio o al login.
                anterior.setProperty("_cerrando_por_navegacion", True)
                anterior.close()
            except RuntimeError:
                # Qt pudo haber destruido ya el objeto.
                continue

    # Deja que Qt procese el primer ciclo de eventos y pinte la nueva ventana.
    QTimer.singleShot(180, finalizar_transicion)


def ajustar_a_pantalla(widget, ancho_pct=0.92, alto_pct=0.90, min_w=800, min_h=560):
    """Adapta la ventana a la pantalla disponible, incluso en equipos de baja resolución."""
    try:
        pantalla = widget.screen() if hasattr(widget, "screen") else None
        pantalla = pantalla or QApplication.primaryScreen()
        if pantalla is None:
            return
        geom = pantalla.availableGeometry()
        ancho_disponible = max(320, geom.width())
        alto_disponible = max(240, geom.height())
        w = min(ancho_disponible, max(min(min_w, ancho_disponible), int(ancho_disponible * ancho_pct)))
        h = min(alto_disponible, max(min(min_h, alto_disponible), int(alto_disponible * alto_pct)))
        # Las restricciones mínimas no deben impedir que quepa en la pantalla.
        widget.setMinimumSize(min(min_w, ancho_disponible), min(min_h, alto_disponible))
        widget.resize(w, h)

        # Algunas ventanas declaran su setMinimumSize después de llamar este helper.
        # Reajustar al terminar el constructor para que esa restricción tampoco las desborde.
        def limitar_despues_del_constructor():
            try:
                pantalla_actual = widget.screen() or QApplication.primaryScreen()
                if pantalla_actual is None:
                    return
                disponible = pantalla_actual.availableGeometry()
                widget.setMinimumSize(min(widget.minimumWidth(), disponible.width()),
                                      min(widget.minimumHeight(), disponible.height()))
                if not widget.isMaximized():
                    widget.resize(min(widget.width(), disponible.width()),
                                  min(widget.height(), disponible.height()))
            except (RuntimeError, AttributeError):
                pass
        QTimer.singleShot(0, limitar_despues_del_constructor)
    except Exception:
        pass


class AjusteAutomaticoVentanas(QObject):
    """Evita que cualquier ventana propia del programa rebase la pantalla disponible."""
    def eventFilter(self, objeto, evento):
        if evento.type() == QEvent.Show and isinstance(objeto, QWidget) and objeto.isWindow():
            # No alterar cuadros estándar pequeños ni menús emergentes.
            if isinstance(objeto, (QMessageBox, QFileDialog, QInputDialog)):
                return False
            def limitar():
                try:
                    if not objeto.isVisible():
                        return
                    pantalla = objeto.screen() or QApplication.primaryScreen()
                    if pantalla is None:
                        return
                    area = pantalla.availableGeometry()
                    objeto.setMinimumSize(min(objeto.minimumWidth(), area.width()),
                                          min(objeto.minimumHeight(), area.height()))
                    objeto.setMaximumSize(area.width(), area.height())
                    if not objeto.isMaximized():
                        objeto.resize(min(objeto.width(), area.width()),
                                      min(objeto.height(), area.height()))
                except (RuntimeError, AttributeError):
                    pass
            QTimer.singleShot(0, limitar)
        return False


# ==========================================
# LOGO Y FONDO DEL SISTEMA
# ==========================================

def normalizar_nombre_archivo(nombre):
    """Quita acentos, espacios y signos para comparar nombres de archivo."""
    nombre = unicodedata.normalize("NFKD", nombre)
    nombre = "".join(caracter for caracter in nombre if not unicodedata.combining(caracter))
    return "".join(caracter.lower() for caracter in nombre if caracter.isalnum())


def obtener_ruta_logo():
    """Busca Frutería andrade logo, aunque tenga acentos o mayúsculas."""
    carpeta_base = obtener_ruta_base()
    carpetas = [
        carpeta_base,
        carpeta_base / "assets",
        carpeta_base / "imagenes",
        carpeta_base / "img",
    ]
    extensiones = {".png", ".jpg", ".jpeg", ".webp", ".bmp"}
    nombre_objetivo = normalizar_nombre_archivo("Frutería andrade logo")

    for carpeta in carpetas:
        if not carpeta.is_dir():
            continue
        try:
            for archivo in carpeta.iterdir():
                if not archivo.is_file() or archivo.suffix.lower() not in extensiones:
                    continue
                nombre = normalizar_nombre_archivo(archivo.stem)
                if nombre == nombre_objetivo:
                    return archivo
        except OSError:
            continue
    return None


RUTA_LOGO = obtener_ruta_logo()


class FondoConLogo(QWidget):
    """Fondo claro con el logo centrado como marca de agua visible y discreta."""

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.fillRect(self.rect(), QColor("#F1F5F9"))

        if RUTA_LOGO:
            pixmap = QPixmap(str(RUTA_LOGO))
            if not pixmap.isNull():
                ancho = max(220, int(self.width() * 0.50))
                alto = max(170, int(self.height() * 0.50))
                imagen = pixmap.scaled(
                    ancho, alto, Qt.KeepAspectRatio, Qt.SmoothTransformation
                )
                x = (self.width() - imagen.width()) // 2
                y = (self.height() - imagen.height()) // 2
                painter.setOpacity(0.24)
                painter.drawPixmap(x, y, imagen)
        painter.end()


# ==========================================
# USUARIOS
# ==========================================

USUARIOS = {
    "Francisco": "1111",
    "Blanca": "2222",
    "Alejandra": "3333",
    "Mantenimiento": "020912"
}


# ==========================================
# REGLAS DE TURNO, PUNTUALIDAD Y ALARMAS
# ==========================================

TURNOS_VALIDOS = ("Mañana", "Tarde")


def clasificar_asistencia(turno: str, tipo_movimiento: str, fecha_hora_str: str):
    """Clasifica entradas y salidas con los horarios configurables por Mantenimiento."""
    tipo = (tipo_movimiento or "").strip().upper()
    try:
        dt = datetime.strptime(fecha_hora_str, "%Y-%m-%d %H:%M:%S")
    except Exception:
        return "NEUTRAL", "Sin hora"

    horarios = cargar_horarios_asistencia()
    turno_norm = "tarde" if (turno or "Mañana").strip().lower() == "tarde" else "manana"
    cfg = horarios.get(turno_norm, HORARIOS_ASISTENCIA_DEFAULT[turno_norm])
    try:
        entrada = _hora_a_minutos(cfg.get("entrada", "06:30" if turno_norm == "manana" else "14:00"))
        salida = _hora_a_minutos(cfg.get("salida", "14:00" if turno_norm == "manana" else "21:00"))
        anticipacion = max(0, min(240, int(cfg.get("anticipacion", 30))))
        tolerancia = max(0, min(240, int(cfg.get("tolerancia", 15 if turno_norm == "manana" else 10))))
    except Exception:
        cfg = HORARIOS_ASISTENCIA_DEFAULT[turno_norm]
        entrada = _hora_a_minutos(cfg["entrada"])
        salida = _hora_a_minutos(cfg["salida"])
        anticipacion = int(cfg["anticipacion"])
        tolerancia = int(cfg["tolerancia"])

    minutos = dt.hour * 60 + dt.minute
    if tipo == "SALIDA":
        if minutos < salida:
            return "NEUTRAL", "Salida anticipada"
        return "NEUTRAL", "Salida registrada"
    if tipo != "ENTRADA":
        return "NEUTRAL", "Movimiento"

    if minutos > salida:
        return "ROJO", "Falta / Fuera de horario"
    if minutos < entrada - anticipacion:
        return "VERDE", "A tiempo"
    if minutos <= entrada:
        return "VERDE", "A tiempo"
    if minutos <= entrada + tolerancia:
        return "AMARILLO", "Retardo"
    return "ROJO", "Falta / Tarde"


def qcolor_asistencia(color_clave: str) -> QColor:
    if color_clave == "VERDE":
        return QColor("#DCFCE7")
    if color_clave == "AMARILLO":
        return QColor("#FEF9C3")
    if color_clave == "ROJO":
        return QColor("#FEE2E2")
    return QColor("#FFFFFF")


def qtexto_asistencia(color_clave: str) -> QColor:
    if color_clave == "VERDE":
        return QColor("#166534")
    if color_clave == "AMARILLO":
        return QColor("#854D0E")
    if color_clave == "ROJO":
        return QColor("#991B1B")
    return QColor("#172B4D")


# ==========================================
# BASE DE DATOS LOCAL Y DOCUMENTOS TXT
# ==========================================

def obtener_ruta_base_datos():
    return obtener_carpeta_datos() / "fruteria_andrade.db"


RUTA_BASE_DATOS = obtener_ruta_base_datos()

# Horarios compartidos por todas las computadoras de la sucursal.
HORARIOS_ASISTENCIA_DEFAULT = {
    "manana": {"entrada": "06:30", "salida": "14:00", "anticipacion": 30, "tolerancia": 15},
    "tarde": {"entrada": "14:00", "salida": "21:00", "anticipacion": 30, "tolerancia": 10},
}
_HORARIOS_ASISTENCIA_CACHE = None
_HORARIOS_ASISTENCIA_CACHE_TS = None


def _hora_a_minutos(valor):
    hora, minuto = str(valor).split(":", 1)
    return int(hora) * 60 + int(minuto)


def _normalizar_horarios(datos):
    salida = {}
    for turno in ("manana", "tarde"):
        base = dict(HORARIOS_ASISTENCIA_DEFAULT[turno])
        recibido = datos.get(turno, {}) if isinstance(datos, dict) else {}
        if isinstance(recibido, dict):
            base.update(recibido)
        # Validar horas para evitar que una configuración dañada afecte los registros.
        for campo in ("entrada", "salida"):
            valor = str(base[campo])
            datetime.strptime(valor, "%H:%M")
            base[campo] = valor
        base["anticipacion"] = max(0, min(240, int(base["anticipacion"])))
        base["tolerancia"] = max(0, min(240, int(base["tolerancia"])))
        salida[turno] = base
    return salida


def cargar_horarios_asistencia(forzar=False):
    global _HORARIOS_ASISTENCIA_CACHE, _HORARIOS_ASISTENCIA_CACHE_TS
    ahora_cache = datetime.now()
    if (_HORARIOS_ASISTENCIA_CACHE is not None and not forzar and
            _HORARIOS_ASISTENCIA_CACHE_TS is not None and
            (ahora_cache - _HORARIOS_ASISTENCIA_CACHE_TS).total_seconds() < 30):
        return json.loads(json.dumps(_HORARIOS_ASISTENCIA_CACHE))
    ruta_local = obtener_carpeta_datos() / "horarios_asistencia.json"
    datos = None
    ruta_red = obtener_ruta_base() / "red_config.json"
    if obtener_configuracion_compartida is not None and ruta_red.exists():
        try:
            compartida = obtener_configuracion_compartida(ruta_red)
            if isinstance(compartida, dict) and isinstance(compartida.get("horarios_asistencia"), dict):
                datos = compartida["horarios_asistencia"]
        except Exception:
            # Si ya existe copia local, se puede consultar sin red; guardar sí exigirá servidor.
            datos = None
    if datos is None and ruta_local.exists():
        try:
            datos = json.loads(ruta_local.read_text(encoding="utf-8"))
        except Exception:
            datos = None
    try:
        normalizados = _normalizar_horarios(datos or HORARIOS_ASISTENCIA_DEFAULT)
    except Exception:
        normalizados = _normalizar_horarios(HORARIOS_ASISTENCIA_DEFAULT)
    _HORARIOS_ASISTENCIA_CACHE = normalizados
    _HORARIOS_ASISTENCIA_CACHE_TS = ahora_cache
    return json.loads(json.dumps(normalizados))


def guardar_horarios_asistencia(datos):
    global _HORARIOS_ASISTENCIA_CACHE, _HORARIOS_ASISTENCIA_CACHE_TS
    normalizados = _normalizar_horarios(datos)
    ruta_red = obtener_ruta_base() / "red_config.json"
    if ruta_red.exists():
        if obtener_configuracion_compartida is None or guardar_configuracion_compartida is None:
            raise RuntimeError("No está disponible el servicio de configuración compartida del servidor.")
        compartida = obtener_configuracion_compartida(ruta_red)
        if not isinstance(compartida, dict):
            compartida = {}
        compartida["horarios_asistencia"] = normalizados
        guardar_configuracion_compartida(ruta_red, compartida)
    carpeta_datos = obtener_carpeta_datos()
    ruta_local = carpeta_datos / "horarios_asistencia.json"
    temporal = ruta_local.with_suffix(".tmp")
    _aplicar_proteccion_so(carpeta_datos, bloquear=False)
    try:
        try:
            temporal.write_text(json.dumps(normalizados, ensure_ascii=False, indent=2), encoding="utf-8")
            os.replace(temporal, ruta_local)
        except Exception:
            # En equipos de red, la configuración central es la fuente principal.
            if not ruta_red.exists():
                raise
    finally:
        asegurar_candado_carpeta()
    _HORARIOS_ASISTENCIA_CACHE = normalizados
    _HORARIOS_ASISTENCIA_CACHE_TS = datetime.now()
    return json.loads(json.dumps(normalizados))


def conectar_bd():
    """Abre la BD central cuando existe red_config.json; nunca cae a una BD local silenciosamente."""
    carpeta = obtener_carpeta_datos()
    carpeta.mkdir(parents=True, exist_ok=True)
    ruta_config_red = obtener_ruta_base() / "red_config.json"
    if ruta_config_red.exists():
        if conectar_remoto is None:
            raise RuntimeError("Falta red_db_client.py. Reinstala el paquete de red de Frutería Andrade.")
        conexion_remota = conectar_remoto(ruta_config_red)
        if conexion_remota is None:
            raise RuntimeError("No se pudo iniciar la conexión con la base de datos central.")
        return conexion_remota
    conexion = sqlite3.connect(obtener_ruta_base_datos())
    conexion.row_factory = sqlite3.Row
    return conexion


def sincronizar_documentos_txt():
    """
    Actualiza los documentos de texto consolidados dentro de la carpeta protegida
    cada vez que se registra, modifica o elimina información.
    """
    carpeta = obtener_carpeta_datos()
    _aplicar_proteccion_so(carpeta, bloquear=False)
    try:
        with conectar_bd() as c:
            # 1. Lista de ventas y cortes en un mismo documento actualizado
            ventas = c.execute(
                "SELECT id, monto, descripcion, usuario, fecha_registro FROM ventas ORDER BY id ASC"
            ).fetchall()
            total_ventas = sum(float(v["monto"]) for v in ventas)
            lineas_ventas = [
                "====================================================================",
                "FRUTERÍA ANDRADE - REGISTRO CONSOLIDADO DE VENTAS Y CORTES",
                f"Última actualización: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
                f"Total de ventas registradas: {len(ventas)}  |  Monto acumulado: ${total_ventas:,.2f}",
                "====================================================================",
                ""
            ]
            for v in ventas:
                lineas_ventas.append(
                    f"[#{v['id']}] Fecha: {v['fecha_registro']} | Sesión/Usuario: {v['usuario']} | "
                    f"Monto: ${float(v['monto']):,.2f} | Descripción: {v['descripcion']}"
                )
            (carpeta / "ventas_y_cortes.txt").write_text("\n".join(lineas_ventas) + "\n", encoding="utf-8")

            # 2. Reportes de fallas en un mismo documento actualizado
            reportes = c.execute(
                """SELECT id, fecha_generacion, reportado_por, descripcion, estado, fecha_resolucion
                   FROM reportes_fallas ORDER BY id ASC"""
            ).fetchall()
            lineas_rep = [
                "====================================================================",
                "FRUTERÍA ANDRADE - REGISTRO CONSOLIDADO DE REPORTES DE FALLAS",
                f"Última actualización: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
                "====================================================================",
                ""
            ]
            for r in reportes:
                res = r["fecha_resolucion"] or "Pendiente"
                lineas_rep.append(
                    f"[Reporte #{r['id']}] Fecha: {r['fecha_generacion']} | Reportado por: {r['reportado_por']} | "
                    f"Estado: {r['estado']} ({res})\n   Descripción: {r['descripcion']}\n"
                )
            (carpeta / "reportes_fallas.txt").write_text("\n".join(lineas_rep) + "\n", encoding="utf-8")

            # 3. Empleados y asistencias
            empleados = c.execute(
                "SELECT id, nombre, puesto, turno, codigo_qr, estado, fecha_registro, fecha_baja FROM empleados ORDER BY id ASC"
            ).fetchall()
            lineas_emp = [
                "====================================================================",
                "FRUTERÍA ANDRADE - PERSONAL REGISTRADO",
                f"Última actualización: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
                "====================================================================",
                ""
            ]
            for e in empleados:
                baja = e["fecha_baja"] or "—"
                lineas_emp.append(
                    f"[ID {e['id']}] {e['nombre']} | Puesto: {e['puesto']} | Turno: {e['turno']} | "
                    f"Clave: {e['codigo_qr']} | Estado: {e['estado']} | Alta: {e['fecha_registro']} | Baja: {baja}"
                )
            (carpeta / "empleados.txt").write_text("\n".join(lineas_emp) + "\n", encoding="utf-8")

            asistencias = c.execute(
                """SELECT a.id, a.fecha_hora, a.empleado_id, e.nombre, e.puesto, e.turno,
                          a.tipo, a.origen, aj.estado AS estado_ajustado, aj.motivo AS motivo_ajuste
                   FROM asistencias a JOIN empleados e ON e.id = a.empleado_id
                   LEFT JOIN ajustes_asistencia aj
                     ON aj.empleado_id = a.empleado_id AND aj.fecha = substr(a.fecha_hora,1,10)
                   ORDER BY a.id ASC"""
            ).fetchall()
            lineas_asis = [
                "====================================================================",
                "FRUTERÍA ANDRADE - HISTORIAL DE ENTRADAS Y SALIDAS",
                f"Última actualización: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
                "====================================================================",
                ""
            ]
            for a in asistencias:
                color_c, estado_h = clasificar_asistencia(a["turno"], a["tipo"], a["fecha_hora"])
                if a["estado_ajustado"]:
                    estado_h = str(a["estado_ajustado"]) + " (CORREGIDO)"
                    color_c = "ROJO" if a["estado_ajustado"] == "FALTA" else ("AMARILLO" if a["estado_ajustado"] == "RETARDO" else "VERDE")
                detalle_ajuste = f" | Motivo ajuste: {a['motivo_ajuste']}" if a["motivo_ajuste"] else ""
                lineas_asis.append(
                    f"[#{a['id']}] {a['fecha_hora']} | {a['nombre']} ({a['puesto']} - {a['turno']}) | "
                    f"{a['tipo']} [{estado_h} / {color_c}] | Origen: {a['origen']}{detalle_ajuste}"
                )
            (carpeta / "asistencias.txt").write_text("\n".join(lineas_asis) + "\n", encoding="utf-8")

            # 4. Alarmas
            alarmas = c.execute(
                """SELECT id, empleado_nombre, tipo_alarma, descripcion, fecha_generacion, atendida
                   FROM alarmas ORDER BY id ASC"""
            ).fetchall()
            lineas_alm = [
                "====================================================================",
                "FRUTERÍA ANDRADE - REGISTRO CONSOLIDADO DE ALARMAS",
                f"Última actualización: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
                "====================================================================",
                ""
            ]
            for al in alarmas:
                est_al = "Atendida" if al["atendida"] else "Activa"
                lineas_alm.append(
                    f"[Alarma #{al['id']}] Fecha: {al['fecha_generacion']} | Empleado: {al['empleado_nombre']} | "
                    f"Tipo: {al['tipo_alarma']} | Estado: {est_al}\n   Descripción: {al['descripcion']}\n"
                )
            (carpeta / "alarmas.txt").write_text("\n".join(lineas_alm) + "\n", encoding="utf-8")

            # 5. Actividad de usuarios
            actividades = c.execute(
                "SELECT id, usuario, fecha_hora, actividad FROM actividad_usuarios ORDER BY id ASC"
            ).fetchall()
            lineas_act = [
                "====================================================================",
                "FRUTERÍA ANDRADE - BITÁCORA DE USUARIOS Y SESIONES",
                f"Última actualización: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
                "====================================================================",
                ""
            ]
            for act in actividades:
                lineas_act.append(
                    f"[#{act['id']}] {act['fecha_hora']} | Usuario: {act['usuario']} | {act['actividad']}"
                )
            (carpeta / "usuarios_y_actividad.txt").write_text("\n".join(lineas_act) + "\n", encoding="utf-8")
    finally:
        asegurar_candado_carpeta()


def generar_cuenta_clave_unica(conexion=None):
    """Genera una cuenta clave numérica única de 4 dígitos."""
    cerrar = False
    if conexion is None:
        conexion = conectar_bd()
        cerrar = True

    try:
        existentes = {
            fila[0]
            for fila in conexion.execute("SELECT codigo_qr FROM empleados").fetchall()
        }
        while True:
            clave = f"{random.randint(1000, 9999)}"
            if clave not in existentes:
                return clave
    finally:
        if cerrar:
            conexion.close()


def inicializar_base_datos():
    asegurar_candado_carpeta()
    empleados_iniciales = [
        ("Ana López", "Cajera", "Mañana", "1042"),
        ("Carlos Martínez", "Almacén", "Mañana", "2185"),
        ("María García", "Ventas", "Tarde", "3490"),
        ("José Hernández", "Reparto", "Mañana", "4712"),
        ("Laura Sánchez", "Cajera", "Tarde", "5834"),
        ("Miguel Torres", "Almacén", "Tarde", "6209"),
        ("Fernanda Ruiz", "Ventas", "Mañana", "7351"),
        ("Daniel Flores", "Reparto", "Tarde", "8463"),
        ("Sofía Ramírez", "Cajera", "Mañana", "9128"),
        ("Roberto Castillo", "Almacén", "Tarde", "9574"),
    ]

    with conectar_bd() as conexion:
        conexion.execute("""
            CREATE TABLE IF NOT EXISTS empleados (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nombre TEXT NOT NULL,
                puesto TEXT NOT NULL,
                turno TEXT NOT NULL DEFAULT 'Mañana',
                codigo_qr TEXT NOT NULL UNIQUE,
                estado TEXT NOT NULL DEFAULT 'Activo',
                fecha_registro TEXT NOT NULL,
                fecha_baja TEXT
            )
        """)
        columnas_empleados = {
            fila["name"]
            for fila in conexion.execute("PRAGMA table_info(empleados)").fetchall()
        }
        if "turno" not in columnas_empleados:
            conexion.execute("ALTER TABLE empleados ADD COLUMN turno TEXT NOT NULL DEFAULT 'Mañana'")
        if "fecha_baja" not in columnas_empleados:
            conexion.execute("ALTER TABLE empleados ADD COLUMN fecha_baja TEXT")
        if "foto_rosto" not in columnas_empleados:
            conexion.execute("ALTER TABLE empleados ADD COLUMN foto_rosto TEXT")
        if "face_encoding" not in columnas_empleados:
            conexion.execute("ALTER TABLE empleados ADD COLUMN face_encoding TEXT")

        filas_antiguas = conexion.execute(
            "SELECT id, codigo_qr FROM empleados WHERE codigo_qr LIKE 'EMP%'"
        ).fetchall()
        for fila in filas_antiguas:
            nueva_clave = generar_cuenta_clave_unica(conexion)
            conexion.execute(
                "UPDATE empleados SET codigo_qr = ? WHERE id = ?",
                (nueva_clave, fila["id"])
            )

        conexion.execute("""
            CREATE TABLE IF NOT EXISTS asistencias (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                empleado_id INTEGER NOT NULL,
                fecha_hora TEXT NOT NULL,
                tipo TEXT NOT NULL CHECK(tipo IN ('ENTRADA', 'SALIDA')),
                origen TEXT DEFAULT 'TERMINAL',
                FOREIGN KEY (empleado_id) REFERENCES empleados(id)
            )
        """)

        conexion.execute("""
            CREATE TABLE IF NOT EXISTS usuarios (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nombre TEXT NOT NULL UNIQUE,
                password TEXT NOT NULL,
                activo INTEGER NOT NULL DEFAULT 1,
                acceso_camaras INTEGER NOT NULL DEFAULT 1,
                acceso_inventario INTEGER NOT NULL DEFAULT 1,
                acceso_base_datos INTEGER NOT NULL DEFAULT 1,
                acceso_v_registro INTEGER NOT NULL DEFAULT 1,
                acceso_v_supervision INTEGER NOT NULL DEFAULT 0,
                acceso_reportes INTEGER NOT NULL DEFAULT 0,
                acceso_alarmas INTEGER NOT NULL DEFAULT 0,
                acceso_precio_existencia INTEGER NOT NULL DEFAULT 1
            )
        """)

        columnas_usuarios = {
            fila["name"]
            for fila in conexion.execute("PRAGMA table_info(usuarios)").fetchall()
        }
        nuevas_cols = {
            "acceso_camaras": 1,
            "acceso_inventario": 1,
            "acceso_base_datos": 1,
            "acceso_v_registro": 1,
            "acceso_v_supervision": 0,
            "acceso_reportes": 0,
            "acceso_alarmas": 0,
            "acceso_editar_empleados": 0,
            "acceso_eliminar_reportes": 0,
            "acceso_editar_asistencias": 0,
            "acceso_precio_existencia": 1,
        }
        for col, default_val in nuevas_cols.items():
            if col not in columnas_usuarios:
                conexion.execute(
                    f"ALTER TABLE usuarios ADD COLUMN {col} INTEGER NOT NULL DEFAULT {default_val}"
                )

        conexion.execute("""
            CREATE TABLE IF NOT EXISTS sesiones (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                usuario TEXT NOT NULL,
                inicio TEXT NOT NULL,
                fin TEXT
            )
        """)
        conexion.execute("""
            CREATE TABLE IF NOT EXISTS actividad_usuarios (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                usuario TEXT NOT NULL,
                fecha_hora TEXT NOT NULL,
                actividad TEXT NOT NULL
            )
        """)
        conexion.execute("""
            CREATE TABLE IF NOT EXISTS reportes_fallas (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                fecha_generacion TEXT NOT NULL,
                reportado_por TEXT,
                descripcion TEXT NOT NULL,
                archivo_generado TEXT,
                estado TEXT NOT NULL DEFAULT 'Pendiente',
                fecha_resolucion TEXT
            )
        """)
        conexion.execute("""
            CREATE TABLE IF NOT EXISTS ventas (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                monto REAL NOT NULL,
                descripcion TEXT NOT NULL,
                usuario TEXT NOT NULL,
                fecha_registro TEXT NOT NULL
            )
        """)
        # Catálogo básico independiente para probar el lector de códigos de barras.
        conexion.execute("""
            CREATE TABLE IF NOT EXISTS productos (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                codigo_barras TEXT NOT NULL UNIQUE,
                nombre TEXT NOT NULL,
                precio REAL NOT NULL DEFAULT 0,
                existencia INTEGER NOT NULL DEFAULT 0
            )
        """)
        conexion.execute("""
            CREATE TABLE IF NOT EXISTS alarmas (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                empleado_id INTEGER NOT NULL,
                empleado_nombre TEXT NOT NULL,
                tipo_alarma TEXT NOT NULL,
                descripcion TEXT NOT NULL,
                fecha_generacion TEXT NOT NULL,
                atendida INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY (empleado_id) REFERENCES empleados(id)
            )
        """)

        # Ajustes de estado diarios: no alteran ni eliminan las entradas/salidas originales.
        conexion.execute("""
            CREATE TABLE IF NOT EXISTS ajustes_asistencia (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                empleado_id INTEGER NOT NULL,
                fecha TEXT NOT NULL,
                estado TEXT NOT NULL CHECK(estado IN ('ASISTENCIA','FALTA','RETARDO')),
                motivo TEXT DEFAULT '',
                modificado_por TEXT NOT NULL,
                fecha_modificacion TEXT NOT NULL,
                UNIQUE(empleado_id, fecha),
                FOREIGN KEY (empleado_id) REFERENCES empleados(id)
            )
        """)
        conexion.execute("""
            CREATE TABLE IF NOT EXISTS historial_ajustes_asistencia (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                empleado_id INTEGER NOT NULL,
                fecha TEXT NOT NULL,
                estado_anterior TEXT,
                estado_nuevo TEXT NOT NULL,
                motivo TEXT DEFAULT '',
                modificado_por TEXT NOT NULL,
                fecha_modificacion TEXT NOT NULL,
                FOREIGN KEY (empleado_id) REFERENCES empleados(id)
            )
        """)

        columnas_reportes = {
            fila["name"]
            for fila in conexion.execute("PRAGMA table_info(reportes_fallas)").fetchall()
        }
        if "estado" not in columnas_reportes:
            conexion.execute(
                "ALTER TABLE reportes_fallas ADD COLUMN estado TEXT NOT NULL DEFAULT 'Pendiente'"
            )
        if "fecha_resolucion" not in columnas_reportes:
            conexion.execute(
                "ALTER TABLE reportes_fallas ADD COLUMN fecha_resolucion TEXT"
            )

        if conexion.execute("SELECT COUNT(*) FROM usuarios").fetchone()[0] == 0:
            conexion.executemany(
                """INSERT INTO usuarios
                   (nombre, password, activo, acceso_camaras, acceso_inventario,
                    acceso_base_datos, acceso_v_registro, acceso_v_supervision,
                    acceso_reportes, acceso_alarmas)
                   VALUES (?, ?, 1, 1, 1, 1, 1, ?, ?, ?)""",
                [
                    ("Francisco", "1111", 0, 0, 0),
                    ("Blanca", "2222", 0, 0, 0),
                    ("Alejandra", "3333", 0, 0, 0),
                    ("Mantenimiento", "020912", 1, 1, 1),
                ]
            )
        else:
            conexion.execute("""
                UPDATE usuarios
                SET acceso_camaras = 1, acceso_inventario = 1, acceso_base_datos = 1,
                    acceso_v_registro = 1, acceso_v_supervision = 1,
                    acceso_reportes = 1, acceso_alarmas = 1,
                    acceso_editar_empleados = 1, acceso_eliminar_reportes = 1,
                    acceso_editar_asistencias = 1
                WHERE nombre = 'Mantenimiento'
            """)

        cantidad = conexion.execute(
            "SELECT COUNT(*) AS total FROM empleados"
        ).fetchone()["total"]

        if cantidad == 0:
            fecha = datetime.now().strftime("%Y-%m-%d")
            conexion.executemany("""
                INSERT INTO empleados
                (nombre, puesto, turno, codigo_qr, estado, fecha_registro)
                VALUES (?, ?, ?, ?, 'Activo', ?)
            """, [
                (nombre, puesto, turno, clave, fecha)
                for nombre, puesto, turno, clave in empleados_iniciales
            ])

    sincronizar_documentos_txt()


def evaluar_y_generar_alarmas_empleado(empleado_id: int, fecha_referencia_str: str):
    """
    Revisa las entradas del empleado en los últimos 7 días (menos de una semana)
    a partir de fecha_referencia_str.
    Si tiene >= 3 en AMARILLO -> alarma tipo 'Retardo' indicando los días de retardo.
    Si tiene >= 3 en ROJO -> alarma tipo 'Insuficiente asistencia' indicando los días.
    """
    try:
        dt_ref = datetime.strptime(fecha_referencia_str, "%Y-%m-%d %H:%M:%S")
    except Exception:
        dt_ref = datetime.now()

    limite_inferior = dt_ref - timedelta(days=7)

    with conectar_bd() as c:
        emp = c.execute(
            "SELECT id, nombre, turno FROM empleados WHERE id = ?", (empleado_id,)
        ).fetchone()
        if not emp:
            return

        entradas = c.execute(
            """SELECT fecha_hora, tipo FROM asistencias
               WHERE empleado_id = ? AND tipo = 'ENTRADA'
               ORDER BY fecha_hora ASC""",
            (empleado_id,)
        ).fetchall()

        dias_amarillo = []
        dias_rojo = []

        for fila in entradas:
            try:
                dt_e = datetime.strptime(fila["fecha_hora"], "%Y-%m-%d %H:%M:%S")
            except Exception:
                continue
            if limite_inferior <= dt_e <= dt_ref + timedelta(minutes=1):
                color_c, _ = clasificar_asistencia(emp["turno"], fila["tipo"], fila["fecha_hora"])
                fecha_corta = dt_e.strftime("%Y-%m-%d (%H:%M)")
                if color_c == "AMARILLO":
                    dias_amarillo.append(fecha_corta)
                elif color_c == "ROJO":
                    dias_rojo.append(fecha_corta)

        ahora_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        if len(dias_amarillo) >= 3:
            desc_ret = (
                f"{len(dias_amarillo)} días con retardo en menos de 1 semana "
                f"(Turno {emp['turno']}): {', '.join(dias_amarillo)}"
            )
            existente_ret = c.execute(
                """SELECT id FROM alarmas
                   WHERE empleado_id = ? AND tipo_alarma = 'Retardo' AND atendida = 0""",
                (empleado_id,)
            ).fetchone()
            if existente_ret:
                c.execute(
                    "UPDATE alarmas SET descripcion = ?, fecha_generacion = ? WHERE id = ?",
                    (desc_ret, ahora_str, existente_ret["id"])
                )
            else:
                c.execute(
                    """INSERT INTO alarmas
                       (empleado_id, empleado_nombre, tipo_alarma, descripcion, fecha_generacion, atendida)
                       VALUES (?, ?, 'Retardo', ?, ?, 0)""",
                    (empleado_id, emp["nombre"], desc_ret, ahora_str)
                )

        if len(dias_rojo) >= 3:
            desc_falta = (
                f"{len(dias_rojo)} días en rojo (falta / llegada tarde grave) en menos de 1 semana "
                f"(Turno {emp['turno']}): {', '.join(dias_rojo)}"
            )
            existente_falta = c.execute(
                """SELECT id FROM alarmas
                   WHERE empleado_id = ? AND tipo_alarma = 'Insuficiente asistencia' AND atendida = 0""",
                (empleado_id,)
            ).fetchone()
            if existente_falta:
                c.execute(
                    "UPDATE alarmas SET descripcion = ?, fecha_generacion = ? WHERE id = ?",
                    (desc_falta, ahora_str, existente_falta["id"])
                )
            else:
                c.execute(
                    """INSERT INTO alarmas
                       (empleado_id, empleado_nombre, tipo_alarma, descripcion, fecha_generacion, atendida)
                       VALUES (?, ?, 'Insuficiente asistencia', ?, ?, 0)""",
                    (empleado_id, emp["nombre"], desc_falta, ahora_str)
                )

    sincronizar_documentos_txt()


def obtener_alarmas(solo_activas=False):
    where = "WHERE atendida = 0" if solo_activas else ""
    with conectar_bd() as c:
        return c.execute(
            f"""SELECT id, empleado_id, empleado_nombre, tipo_alarma,
                       descripcion, fecha_generacion, atendida
                FROM alarmas
                {where}
                ORDER BY id DESC"""
        ).fetchall()


def contar_alarmas_activas() -> int:
    with conectar_bd() as c:
        fila = c.execute("SELECT COUNT(*) AS total FROM alarmas WHERE atendida = 0").fetchone()
        return int(fila["total"]) if fila else 0


def marcar_alarma_atendida(alarma_id: int):
    with conectar_bd() as c:
        c.execute("UPDATE alarmas SET atendida = 1 WHERE id = ?", (alarma_id,))
    sincronizar_documentos_txt()


def eliminar_alarma(alarma_id: int):
    """Elimina una alarma seleccionada y actualiza los TXT consolidados."""
    with conectar_bd() as c:
        c.execute("DELETE FROM alarmas WHERE id = ?", (int(alarma_id),))
    sincronizar_documentos_txt()


def obtener_permisos_usuario(nombre_usuario):
    """Devuelve diccionario con permisos de acceso del usuario del sistema."""
    if nombre_usuario == "Mantenimiento":
        return {
            "acceso_camaras": True,
            "acceso_inventario": True,
            "acceso_base_datos": True,
            "acceso_v_registro": True,
            "acceso_v_supervision": True,
            "acceso_reportes": True,
            "acceso_alarmas": True,
            "acceso_editar_empleados": True,
            "acceso_eliminar_reportes": True,
            "acceso_editar_asistencias": True,
            "acceso_precio_existencia": True,
        }
    with conectar_bd() as conexion:
        fila = conexion.execute("""
            SELECT acceso_camaras, acceso_inventario, acceso_base_datos,
                   acceso_v_registro, acceso_v_supervision,
                   acceso_reportes, acceso_alarmas,
                   acceso_editar_empleados, acceso_eliminar_reportes,
                   acceso_editar_asistencias, acceso_precio_existencia
            FROM usuarios
            WHERE nombre = ?
        """, (nombre_usuario,)).fetchone()
        if not fila:
            return {
                "acceso_camaras": False,
                "acceso_inventario": False,
                "acceso_base_datos": False,
                "acceso_v_registro": False,
                "acceso_v_supervision": False,
                "acceso_reportes": False,
                "acceso_alarmas": False,
                "acceso_editar_empleados": False,
                "acceso_eliminar_reportes": False,
                "acceso_editar_asistencias": False,
                "acceso_precio_existencia": False,
            }
        return {
            "acceso_camaras": bool(fila["acceso_camaras"]),
            "acceso_inventario": bool(fila["acceso_inventario"]),
            "acceso_base_datos": bool(fila["acceso_base_datos"]),
            "acceso_v_registro": bool(fila["acceso_v_registro"]),
            "acceso_v_supervision": bool(fila["acceso_v_supervision"]),
            "acceso_reportes": bool(fila["acceso_reportes"]),
            "acceso_alarmas": bool(fila["acceso_alarmas"]),
            "acceso_editar_empleados": bool(fila["acceso_editar_empleados"]),
            "acceso_eliminar_reportes": bool(fila["acceso_eliminar_reportes"]),
            "acceso_editar_asistencias": bool(fila["acceso_editar_asistencias"]),
            "acceso_precio_existencia": bool(fila["acceso_precio_existencia"]),
        }


def guardar_permisos_usuario(
    usuario_id, camaras, inventario, base_datos,
    v_registro, v_supervision, reportes, alarmas,
    editar_empleados=False, eliminar_reportes=False, editar_asistencias=False,
    precio_existencia=True
):
    with conectar_bd() as conexion:
        fila = conexion.execute("SELECT nombre FROM usuarios WHERE id = ?", (usuario_id,)).fetchone()
        if fila and fila["nombre"] == "Mantenimiento":
            camaras = inventario = base_datos = v_registro = v_supervision = reportes = alarmas = 1
            editar_empleados = eliminar_reportes = editar_asistencias = 1
            precio_existencia = 1
        conexion.execute("""
            UPDATE usuarios
            SET acceso_camaras = ?, acceso_inventario = ?, acceso_base_datos = ?,
                acceso_v_registro = ?, acceso_v_supervision = ?,
                acceso_reportes = ?, acceso_alarmas = ?,
                acceso_editar_empleados = ?, acceso_eliminar_reportes = ?,
                acceso_editar_asistencias = ?, acceso_precio_existencia = ?
            WHERE id = ?
        """, (
            1 if camaras else 0,
            1 if inventario else 0,
            1 if base_datos else 0,
            1 if v_registro else 0,
            1 if v_supervision else 0,
            1 if reportes else 0,
            1 if alarmas else 0,
            1 if editar_empleados else 0,
            1 if eliminar_reportes else 0,
            1 if editar_asistencias else 0,
            1 if precio_existencia else 0,
            usuario_id
        ))
    sincronizar_documentos_txt()


def registrar_venta_bd(monto, descripcion, usuario):
    fecha_texto = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with conectar_bd() as conexion:
        conexion.execute("""
            INSERT INTO ventas (monto, descripcion, usuario, fecha_registro)
            VALUES (?, ?, ?, ?)
        """, (float(monto), descripcion.strip(), usuario, fecha_texto))
    sincronizar_documentos_txt()
    return fecha_texto


def modificar_venta_bd(venta_id, nuevo_monto, nueva_descripcion):
    with conectar_bd() as conexion:
        conexion.execute("""
            UPDATE ventas
            SET monto = ?, descripcion = ?
            WHERE id = ?
        """, (float(nuevo_monto), nueva_descripcion.strip(), venta_id))
    sincronizar_documentos_txt()


def eliminar_venta_bd(venta_id):
    with conectar_bd() as conexion:
        conexion.execute("DELETE FROM ventas WHERE id = ?", (venta_id,))
    sincronizar_documentos_txt()


def obtener_ventas_bd():
    with conectar_bd() as conexion:
        return conexion.execute("""
            SELECT id, monto, descripcion, usuario, fecha_registro
            FROM ventas
            ORDER BY id DESC
        """).fetchall()


def guardar_reporte_falla(descripcion, reportado_por=""):
    ahora = datetime.now()
    fecha_texto = ahora.strftime("%Y-%m-%d %H:%M:%S")
    ruta_consolidado = obtener_carpeta_datos() / "reportes_fallas.txt"

    quien = reportado_por.strip() if reportado_por.strip() else "No especificado"
    with conectar_bd() as conexion:
        conexion.execute("""
            INSERT INTO reportes_fallas
            (fecha_generacion, reportado_por, descripcion, archivo_generado, estado)
            VALUES (?, ?, ?, ?, 'Pendiente')
        """, (fecha_texto, quien, descripcion.strip(), str(ruta_consolidado)))

    sincronizar_documentos_txt()
    return fecha_texto, ruta_consolidado


def obtener_reportes_fallas():
    with conectar_bd() as conexion:
        return conexion.execute("""
            SELECT id, fecha_generacion, reportado_por, descripcion,
                   archivo_generado, estado, fecha_resolucion
            FROM reportes_fallas
            ORDER BY id DESC
        """).fetchall()


def contar_reportes_pendientes():
    with conectar_bd() as conexion:
        fila = conexion.execute("""
            SELECT COUNT(*) AS total
            FROM reportes_fallas
            WHERE estado IS NULL OR estado != 'Resuelto'
        """).fetchone()
        return int(fila["total"]) if fila else 0


def obtener_reporte_por_id(reporte_id):
    with conectar_bd() as conexion:
        return conexion.execute("""
            SELECT id, fecha_generacion, reportado_por, descripcion,
                   archivo_generado, estado, fecha_resolucion
            FROM reportes_fallas
            WHERE id = ?
        """, (reporte_id,)).fetchone()


def marcar_reporte_resuelto(reporte_id):
    fecha_res = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with conectar_bd() as conexion:
        conexion.execute("""
            UPDATE reportes_fallas
            SET estado = 'Resuelto', fecha_resolucion = ?
            WHERE id = ?
        """, (fecha_res, reporte_id))
    sincronizar_documentos_txt()
    return fecha_res


def eliminar_reporte_bd(reporte_id):
    with conectar_bd() as conexion:
        conexion.execute("DELETE FROM reportes_fallas WHERE id = ?", (reporte_id,))
    sincronizar_documentos_txt()


def obtener_usuarios_activos():
    try:
        with conectar_bd() as conexion:
            return conexion.execute(
                "SELECT nombre FROM usuarios WHERE activo=1 ORDER BY nombre"
            ).fetchall()
    except (ConnectionError, RuntimeError, json.JSONDecodeError, OSError):
        # BASE puede mostrar el formulario de acceso aunque el servidor esté caído.
        # No inventa usuarios ni usa una base local: la lista se vuelve a consultar
        # cuando el usuario intenta entrar.
        if not es_terminal_checador():
            return [{"nombre": "Mantenimiento"}] if obtener_rol_equipo() in ("servidor", "mantenimiento") else []
        if obtener_rol_equipo() in ("servidor", "mantenimiento"):
            return [{"nombre": "Mantenimiento"}]
        raise


def validar_usuario(nombre, password):
    try:
        with conectar_bd() as conexion:
            fila = conexion.execute(
                "SELECT id FROM usuarios WHERE nombre=? AND password=? AND activo=1",
                (nombre, password)
            ).fetchone()
            return fila is not None
    except (ConnectionError, RuntimeError, json.JSONDecodeError, OSError):
        # Solo la PC servidor puede usar el acceso local de Mantenimiento.
        # BASE debe informar que no hay conexión, nunca fingir una contraseña incorrecta.
        if obtener_rol_equipo() in ("servidor", "mantenimiento"):
            return nombre == "Mantenimiento" and password == USUARIOS.get("Mantenimiento")
        raise


def registrar_inicio_sesion(usuario):
    ahora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with conectar_bd() as conexion:
        cur = conexion.execute(
            "INSERT INTO sesiones (usuario, inicio) VALUES (?, ?)", (usuario, ahora)
        )
        conexion.execute(
            "INSERT INTO actividad_usuarios (usuario, fecha_hora, actividad) VALUES (?, ?, ?)",
            (usuario, ahora, "Inicio de sesión")
        )
        sesion_id = cur.lastrowid
    # No reconstruir los seis documentos consolidados al iniciar sesión.
    # El registro de sesión queda guardado inmediatamente en la BD central.
    return sesion_id


def registrar_actividad(usuario, actividad):
    if not usuario:
        return
    with conectar_bd() as conexion:
        conexion.execute(
            "INSERT INTO actividad_usuarios (usuario, fecha_hora, actividad) VALUES (?, ?, ?)",
            (usuario, datetime.now().strftime("%Y-%m-%d %H:%M:%S"), actividad)
        )
    # La actividad queda guardada en la BD central; no regenerar todos los TXT
    # por cada acción de navegación o apertura de ventana.


def cerrar_sesion_bd(sesion_id, usuario):
    if not sesion_id:
        return
    ahora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with conectar_bd() as conexion:
        conexion.execute("UPDATE sesiones SET fin=? WHERE id=?", (ahora, sesion_id))
        conexion.execute(
            "INSERT INTO actividad_usuarios (usuario, fecha_hora, actividad) VALUES (?, ?, ?)",
            (usuario, ahora, "Cierre de sesión")
        )
    # El cierre y su actividad quedan guardados en la BD central.


def registrar_evento_cuenta_clave(cuenta_clave, tipo, origen="TERMINAL", empleado_id=None):
    tipo = tipo.strip().upper()
    if tipo not in ("ENTRADA", "SALIDA"):
        raise ValueError("El movimiento debe ser ENTRADA o SALIDA.")

    clave_limpia = cuenta_clave.strip()
    if not clave_limpia:
        return False

    fecha_hora_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    with conectar_bd() as conexion:
        if empleado_id is not None:
            empleado = conexion.execute(
                "SELECT id FROM empleados WHERE id = ? AND codigo_qr = ? AND estado = 'Activo'",
                (empleado_id, clave_limpia)
            ).fetchone()
        else:
            empleado = conexion.execute(
                "SELECT id FROM empleados WHERE codigo_qr = ? AND estado = 'Activo'",
                (clave_limpia,)
            ).fetchone()

        if empleado is None:
            return False

        emp_id_real = empleado["id"]
        conexion.execute("""
            INSERT INTO asistencias
            (empleado_id, fecha_hora, tipo, origen)
            VALUES (?, ?, ?, ?)
        """, (
            emp_id_real,
            fecha_hora_str,
            tipo,
            origen
        ))

    if tipo == "ENTRADA":
        try:
            evaluar_y_generar_alarmas_empleado(emp_id_real, fecha_hora_str)
        except ConnectionError:
            # La asistencia ya quedó insertada; una falla posterior no debe duplicarla.
            pass

    try:
        sincronizar_documentos_txt()
    except ConnectionError:
        # Los TXT son documentos auxiliares; la asistencia ya está en la BD central.
        pass
    return True


def ruta_cache_empleados():
    return obtener_carpeta_datos() / "cache_empleados_checador.json"


def cargar_cache_empleados():
    ruta = ruta_cache_empleados()
    try:
        datos = json.loads(ruta.read_text(encoding="utf-8"))
        return datos if isinstance(datos, list) else []
    except Exception:
        return []


def guardar_cache_empleados(filas):
    campos = (
        "id", "nombre", "puesto", "turno", "codigo_qr", "cuenta_clave",
        "estado", "face_encoding", "fecha_registro", "fecha_baja"
    )
    salida = []
    for fila in filas:
        item = {}
        for campo in campos:
            try:
                valor = fila[campo]
            except Exception:
                valor = None
            item[campo] = valor
        salida.append(item)
    carpeta = obtener_carpeta_datos()
    _aplicar_proteccion_so(carpeta, bloquear=False)
    try:
        ruta = ruta_cache_empleados()
        temporal = ruta.with_suffix(".tmp")
        temporal.write_text(json.dumps(salida, ensure_ascii=False), encoding="utf-8")
        os.replace(temporal, ruta)
    finally:
        asegurar_candado_carpeta()


def ruta_cola_registros_offline():
    carpeta = obtener_carpeta_datos() / "registros_pendientes_red"
    carpeta.mkdir(parents=True, exist_ok=True)
    return carpeta / "cola_registros.json"


def guardar_registro_pendiente_local(empleado, tipo, origen="CHECADOR_OFFLINE", frame=None):
    """Guarda un movimiento pendiente y una foto de respaldo cuando no hay servidor."""
    carpeta = obtener_carpeta_datos() / "registros_pendientes_red"
    carpeta.mkdir(parents=True, exist_ok=True)
    event_id = str(uuid.uuid4())
    foto64 = ""
    _aplicar_proteccion_so(obtener_carpeta_datos(), bloquear=False)
    try:
        if cv2 is not None and frame is not None:
            try:
                ok, codificada = cv2.imencode(
                    ".jpg", frame, [int(cv2.IMWRITE_JPEG_QUALITY), 72]
                )
                if ok:
                    contenido = codificada.tobytes()
                    foto64 = base64.b64encode(contenido).decode("ascii")
                    (carpeta / f"{event_id}.jpg").write_bytes(contenido)
            except Exception:
                foto64 = ""
    except Exception:
        foto64 = ""

    evento = {
        "event_id": event_id,
        "codigo_qr": str(empleado.get("codigo_qr", empleado.get("cuenta_clave", ""))).strip(),
        "empleado_nombre": str(empleado.get("nombre", "")),
        "turno": str(empleado.get("turno", "")),
        "tipo": str(tipo).upper(),
        "fecha_hora": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "origen": origen,
        "foto_base64": foto64
    }
    ruta = ruta_cola_registros_offline()
    try:
        cola = json.loads(ruta.read_text(encoding="utf-8")) if ruta.exists() else []
        if not isinstance(cola, list):
            cola = []
    except Exception:
        cola = []
    cola.append(evento)
    try:
        temporal = ruta.with_suffix(".tmp")
        temporal.write_text(json.dumps(cola, ensure_ascii=False), encoding="utf-8")
        os.replace(temporal, ruta)
    finally:
        asegurar_candado_carpeta()
    return evento


def sincronizar_cola_registros_offline():
    ruta_config = obtener_ruta_base() / "red_config.json"
    ruta_cola = ruta_cola_registros_offline()
    if not ruta_config.exists() or not ruta_cola.exists():
        return 0
    if sincronizar_asistencias_pendientes is None:
        return 0
    try:
        if enviar_heartbeat is not None:
            enviar_heartbeat(ruta_config)
        cola = json.loads(ruta_cola.read_text(encoding="utf-8"))
        if not cola:
            return 0
        respuesta = sincronizar_asistencias_pendientes(ruta_config, cola[:20])
        aceptados = set(respuesta.get("aceptados", []))
        restantes = [ev for ev in cola if ev.get("event_id") not in aceptados]
        carpeta = obtener_carpeta_datos()
        _aplicar_proteccion_so(carpeta, bloquear=False)
        try:
            temporal = ruta_cola.with_suffix(".tmp")
            temporal.write_text(json.dumps(restantes, ensure_ascii=False), encoding="utf-8")
            os.replace(temporal, ruta_cola)
        finally:
            asegurar_candado_carpeta()
        return len(aceptados)
    except Exception:
        return 0


def obtener_configuracion_red_local():
    ruta = obtener_ruta_base() / "red_config.json"
    try:
        return json.loads(ruta.read_text(encoding="utf-8"))
    except Exception:
        return {}


def obtener_rol_equipo():
    return str(obtener_configuracion_red_local().get("role", "")).strip().lower()


def es_terminal_checador():
    """Esta compilación corresponde exclusivamente a BASE, nunca a CHECADOR."""
    return False


def puede_abrir_sin_servidor():
    return obtener_rol_equipo() in (
        "servidor", "mantenimiento", "estacion", "checador", "terminal", "checador_asistencia"
    )


def obtener_empleado_por_clave(cuenta_clave):
    try:
        with conectar_bd() as conexion:
            return conexion.execute(
                "SELECT * FROM empleados WHERE codigo_qr = ? AND estado = 'Activo'",
                (cuenta_clave.strip(),)
            ).fetchone()
    except ConnectionError:
        for emp in cargar_cache_empleados():
            clave = str(emp.get("codigo_qr") or emp.get("cuenta_clave") or "").strip()
            if clave == cuenta_clave.strip() and emp.get("estado", "Activo") == "Activo":
                return emp
        raise


def obtener_empleados(filtro="", incluir_inactivos=False):
    condiciones = []
    parametros = []
    if not incluir_inactivos:
        condiciones.append("e.estado = 'Activo'")
    if filtro.strip():
        patron = f"%{filtro.strip()}%"
        condiciones.append("(e.nombre LIKE ? OR e.codigo_qr LIKE ? OR e.puesto LIKE ? OR e.turno LIKE ?)")
        parametros.extend([patron, patron, patron, patron])
    where = ("WHERE " + " AND ".join(condiciones)) if condiciones else ""
    try:
        with conectar_bd() as conexion:
            filas = conexion.execute(f"""
                SELECT e.*, e.codigo_qr AS cuenta_clave, COUNT(a.id) AS total_eventos
                FROM empleados e
                LEFT JOIN asistencias a ON a.empleado_id = e.id
                {where}
                GROUP BY e.id
                ORDER BY e.nombre COLLATE NOCASE
            """, parametros).fetchall()
        guardar_cache_empleados(filas)
        return filas
    except ConnectionError:
        cache = cargar_cache_empleados()
        resultado = []
        patron = filtro.strip().casefold()
        for emp in cache:
            if not incluir_inactivos and emp.get("estado", "Activo") != "Activo":
                continue
            if patron and not any(
                patron in str(emp.get(k, "")).casefold()
                for k in ("nombre", "codigo_qr", "puesto", "turno")
            ):
                continue
            resultado.append(emp)
        return resultado


def obtener_empleado(empleado_id):
    with conectar_bd() as conexion:
        return conexion.execute("""
            SELECT *, codigo_qr AS cuenta_clave FROM empleados WHERE id = ?
        """, (empleado_id,)).fetchone()


def obtener_asistencias(empleado_id):
    with conectar_bd() as conexion:
        return conexion.execute("""
            SELECT fecha_hora, tipo, origen
            FROM asistencias
            WHERE empleado_id = ?
            ORDER BY fecha_hora DESC
        """, (empleado_id,)).fetchall()


def obtener_ultimas_asistencias(limite=15):
    try:
        with conectar_bd() as conexion:
            return conexion.execute("""
                SELECT a.fecha_hora, a.empleado_id, e.nombre, e.puesto, e.turno, e.codigo_qr AS cuenta_clave, a.tipo, a.origen
                FROM asistencias a
                JOIN empleados e ON e.id = a.empleado_id
                ORDER BY a.id DESC
                LIMIT ?
            """, (limite,)).fetchall()
    except ConnectionError:
        return []


# ==========================================
# ESTILO DE BOTON CERRAR SESION
# ==========================================

def estilo_boton_salir(boton):
    boton.setCursor(Qt.PointingHandCursor)
    boton.setFixedHeight(40)
    boton.setStyleSheet("""
        QPushButton {
            background-color: #DC2626;
            color: white;
            border: none;
            border-radius: 9px;
            padding: 8px 15px;
            font-size: 13px;
            font-weight: bold;
        }
        QPushButton:hover {
            background-color: #B91C1C;
        }
    """)


# ==========================================
# DIÁLOGO DE ALARMAS PARA USUARIOS AUTORIZADOS
# ==========================================

class VentanaAlarmasUsuario(QDialog):
    """Muestra las alarmas de retardos e insuficiente asistencia para usuarios autorizados."""

    def __init__(self, usuario, parent=None):
        super().__init__(parent)
        self.usuario = usuario
        self.setWindowTitle(f"FRUTERÍA ANDRADE - Alarmas ({usuario})")
        self.setMinimumSize(880, 540)
        ajustar_a_pantalla(self, 0.85, 0.85, 880, 540)
        self.setWindowFlags(
            self.windowFlags()
            | Qt.WindowMaximizeButtonHint
            | Qt.WindowMinimizeButtonHint
        )
        self.setStyleSheet("""
            QDialog {
                background-color: #F1F5F9;
                color: #172B4D;
            }
            QTableWidget {
                background-color: #FFFFFF;
                alternate-background-color: #F8FAFC;
                color: #172B4D;
                gridline-color: #E2E8F0;
                border: 1px solid #CBD5E1;
                border-radius: 8px;
                selection-background-color: #DBEAFE;
                selection-color: #172B4D;
                font-size: 13px;
            }
            QHeaderView::section {
                background-color: #14243A;
                color: #FFFFFF;
                padding: 11px 8px;
                border: none;
                font-weight: bold;
            }
        """)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(12)

        encabezado = QHBoxLayout()
        titulo = QLabel("ALARMA — RETARDOS E INSUFICIENTE ASISTENCIA")
        titulo.setStyleSheet("font-size: 21px; font-weight: 800; color: #172B4D;")

        self.lbl_contador = QLabel()
        self.lbl_contador.setStyleSheet(
            "color: #991B1B; background-color: #FEE2E2; border-radius: 8px; "
            "padding: 8px 14px; font-weight: bold;"
        )

        encabezado.addWidget(titulo)
        encabezado.addStretch()
        encabezado.addWidget(self.lbl_contador)
        layout.addLayout(encabezado)

        self.tabla = QTableWidget(0, 5)
        self.tabla.setHorizontalHeaderLabels([
            "NOMBRE", "ALARMA", "DESCRIPCIÓN (DÍAS)", "FECHA", "ESTADO"
        ])
        self.tabla.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.tabla.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.tabla.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.tabla.setSelectionMode(QAbstractItemView.SingleSelection)
        self.tabla.verticalHeader().setVisible(False)
        self.tabla.setAlternatingRowColors(True)
        layout.addWidget(self.tabla, 1)

        pie = QHBoxLayout()
        btn_atender = QPushButton("✓  MARCAR ALARMA ATENDIDA")
        btn_atender.setCursor(Qt.PointingHandCursor)
        btn_atender.setMinimumHeight(40)
        btn_atender.setStyleSheet("""
            QPushButton {
                background-color: #16A34A;
                color: white;
                border: none;
                border-radius: 8px;
                padding: 10px 18px;
                font-weight: bold;
            }
            QPushButton:hover { background-color: #15803D; }
        """)
        btn_atender.clicked.connect(self.marcar_atendida)

        btn_eliminar = QPushButton("🗑  ELIMINAR ALARMA")
        btn_eliminar.setCursor(Qt.PointingHandCursor)
        btn_eliminar.setMinimumHeight(40)
        btn_eliminar.setStyleSheet("QPushButton{background:#DC2626;color:white;border:0;border-radius:8px;padding:10px 18px;font-weight:bold;} QPushButton:hover{background:#B91C1C;}")
        btn_eliminar.clicked.connect(self.eliminar_alarma_seleccionada)

        pie.addWidget(btn_atender)
        pie.addWidget(btn_eliminar)
        pie.addStretch()

        btn_cerrar = QPushButton("CERRAR")
        btn_cerrar.setCursor(Qt.PointingHandCursor)
        btn_cerrar.setMinimumHeight(40)
        btn_cerrar.setStyleSheet("""
            QPushButton {
                background-color: #2563EB;
                color: white;
                border: none;
                border-radius: 8px;
                padding: 10px 20px;
                font-weight: bold;
            }
            QPushButton:hover { background-color: #1D4ED8; }
        """)
        btn_cerrar.clicked.connect(self.accept)
        pie.addWidget(btn_cerrar)
        layout.addLayout(pie)

        self.cargar_alarmas()

    def cargar_alarmas(self):
        alarmas = obtener_alarmas(solo_activas=False)
        activas = sum(1 for a in alarmas if not a["atendida"])
        self.lbl_contador.setText(f"{activas} ALARMAS ACTIVAS")
        self.tabla.setRowCount(len(alarmas))

        for fila, al in enumerate(alarmas):
            es_activa = not bool(al["atendida"])
            estado_txt = "ALARMA ACTIVA" if es_activa else "Atendida"
            valores = [
                al["empleado_nombre"],
                f"Alarma: {al['tipo_alarma']}",
                al["descripcion"],
                al["fecha_generacion"],
                estado_txt,
            ]
            for col, val in enumerate(valores):
                item = QTableWidgetItem(str(val))
                item.setData(Qt.UserRole, al["id"])
                if col in (1, 3, 4):
                    item.setTextAlignment(Qt.AlignCenter)
                if es_activa and col in (0, 1, 4):
                    item.setBackground(QColor("#FEE2E2"))
                    item.setForeground(QColor("#991B1B"))
                else:
                    item.setForeground(QColor("#172B4D"))
                self.tabla.setItem(fila, col, item)

    def marcar_atendida(self):
        fila = self.tabla.currentRow()
        if fila < 0:
            QMessageBox.information(self, "Selecciona una alarma", "Selecciona una alarma de la tabla.")
            return
        alarma_id = self.tabla.item(fila, 0).data(Qt.UserRole)
        marcar_alarma_atendida(alarma_id)
        registrar_actividad(self.usuario, f"Marcó como atendida la alarma #{alarma_id}")
        self.cargar_alarmas()

    def eliminar_alarma_seleccionada(self):
        fila = self.tabla.currentRow()
        if fila < 0:
            QMessageBox.information(self, "Selecciona una alarma", "Selecciona una alarma de la tabla.")
            return
        alarma_id = self.tabla.item(fila, 0).data(Qt.UserRole)
        respuesta = QMessageBox.question(
            self, "Confirmar eliminación",
            f"¿Deseas eliminar definitivamente la alarma #{alarma_id}?",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No
        )
        if respuesta != QMessageBox.Yes:
            return
        eliminar_alarma(alarma_id)
        registrar_actividad(self.usuario, f"Eliminó la alarma #{alarma_id}")
        self.cargar_alarmas()
        QMessageBox.information(self, "Alarma eliminada", f"La alarma #{alarma_id} fue eliminada.")


# ==========================================
# DIÁLOGO DE REPORTES PARA USUARIOS AUTORIZADOS
# ==========================================

class VentanaEdicionEmpleadoUsuario(QDialog):
    """Edición limitada de datos de empleados para usuarios autorizados por Mantenimiento."""

    def __init__(self, empleado_id, usuario, parent=None):
        super().__init__(parent)
        self.empleado_id = empleado_id
        self.usuario = usuario
        self.setWindowTitle("Modificar datos del empleado")
        self.setMinimumWidth(440)
        self.setStyleSheet("""
            QDialog { background-color: #F1F5F9; color: #172B4D; }
            QLabel { color: #172B4D; background: transparent; font-weight: 600; }
            QLineEdit, QComboBox {
                background-color: #FFFFFF; color: #172B4D;
                border: 1px solid #CBD5E1; border-radius: 8px;
                padding: 9px 11px; min-height: 22px;
            }
        """)
        self.empleado_id = int(empleado_id)
        empleado = obtener_empleado(self.empleado_id)
        if empleado is None:
            QMessageBox.warning(self, "Empleado no encontrado", "No se encontró el empleado seleccionado.")
            self.reject()
            return

        form = QFormLayout(self)
        form.setContentsMargins(24, 22, 24, 20)
        form.setSpacing(12)
        self.nombre = QLineEdit(empleado["nombre"] or "")
        self.puesto = QLineEdit(empleado["puesto"] or "")
        self.turno = QComboBox()
        self.turno.addItems(list(TURNOS_VALIDOS))
        idx = self.turno.findText(empleado["turno"] or "Mañana")
        if idx >= 0:
            self.turno.setCurrentIndex(idx)
        self.cuenta_clave = QLineEdit(empleado["cuenta_clave"] or "")
        form.addRow("Nombre:", self.nombre)
        form.addRow("Puesto:", self.puesto)
        form.addRow("Turno:", self.turno)
        form.addRow("Cuenta clave:", self.cuenta_clave)
        aviso = QLabel("La fotografía y el reconocimiento facial solo pueden modificarse desde Mantenimiento.")
        aviso.setWordWrap(True)
        aviso.setStyleSheet("color:#64748B;font-size:11px;font-weight:normal;")
        form.addRow("", aviso)
        botones = QDialogButtonBox(QDialogButtonBox.Save | QDialogButtonBox.Cancel)
        botones.accepted.connect(self.guardar)
        botones.rejected.connect(self.reject)
        form.addRow(botones)

    def guardar(self):
        datos = (self.nombre.text().strip(), self.puesto.text().strip(),
                 self.turno.currentText().strip(), self.cuenta_clave.text().strip())
        if not all(datos):
            QMessageBox.warning(self, "Datos incompletos", "Completa nombre, puesto, turno y cuenta clave.")
            return
        try:
            with conectar_bd() as c:
                c.execute("UPDATE empleados SET nombre=?, puesto=?, turno=?, codigo_qr=? WHERE id=?",
                          (*datos, self.empleado_id))
        except sqlite3.IntegrityError:
            QMessageBox.warning(self, "Cuenta clave duplicada", "Esa cuenta clave ya está asignada a otra persona.")
            return
        sincronizar_documentos_txt()
        registrar_actividad(self.usuario, f"Modificó los datos del empleado {datos[0]}")
        self.accept()


class VentanaReportesUsuario(QDialog):
    """Permite a usuarios autorizados ver la lista de reportes de fallas y su descripción."""

    def __init__(self, usuario, parent=None):
        super().__init__(parent)
        self.usuario = usuario
        self.setWindowTitle(f"FRUTERÍA ANDRADE - Reportes de Fallas ({usuario})")
        self.setMinimumSize(860, 560)
        ajustar_a_pantalla(self, 0.85, 0.85, 860, 560)
        self.setWindowFlags(
            self.windowFlags()
            | Qt.WindowMaximizeButtonHint
            | Qt.WindowMinimizeButtonHint
        )
        self.setStyleSheet("""
            QDialog {
                background-color: #F1F5F9;
                color: #172B4D;
            }
            QTableWidget {
                background-color: #FFFFFF;
                alternate-background-color: #F8FAFC;
                color: #172B4D;
                gridline-color: #E2E8F0;
                border: 1px solid #CBD5E1;
                border-radius: 8px;
                selection-background-color: #DBEAFE;
                selection-color: #172B4D;
                font-size: 13px;
            }
            QHeaderView::section {
                background-color: #14243A;
                color: #FFFFFF;
                padding: 11px 8px;
                border: none;
                font-weight: bold;
            }
            QTextEdit {
                background-color: #FFFFFF;
                color: #172B4D;
                border: 1px solid #CBD5E1;
                border-radius: 8px;
                padding: 10px;
                font-size: 13px;
            }
        """)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(12)

        encabezado = QHBoxLayout()
        titulo = QLabel("LISTA DE REPORTES DE FALLAS")
        titulo.setStyleSheet("font-size: 22px; font-weight: 800; color: #172B4D;")

        self.lbl_contador = QLabel()
        self.lbl_contador.setStyleSheet(
            "color: #B45309; background-color: #FEF3C7; border-radius: 8px; "
            "padding: 8px 14px; font-weight: bold;"
        )

        encabezado.addWidget(titulo)
        encabezado.addStretch()
        encabezado.addWidget(self.lbl_contador)
        layout.addLayout(encabezado)

        self.tabla = QTableWidget(0, 5)
        self.tabla.setHorizontalHeaderLabels([
            "ID", "FECHA GENERACIÓN", "REPORTADO POR", "ESTADO", "DESCRIPCIÓN RESUMIDA"
        ])
        self.tabla.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.tabla.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.tabla.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.tabla.setSelectionMode(QAbstractItemView.SingleSelection)
        self.tabla.verticalHeader().setVisible(False)
        self.tabla.setAlternatingRowColors(True)
        self.tabla.currentCellChanged.connect(self.mostrar_detalle_seleccionado)
        layout.addWidget(self.tabla, 2)

        lbl_det = QLabel("DESCRIPCIÓN COMPLETA DEL REPORTE SELECCIONADO:")
        lbl_det.setStyleSheet("font-size: 13px; font-weight: bold; color: #334155;")
        layout.addWidget(lbl_det)

        self.visor_descripcion = QTextEdit()
        self.visor_descripcion.setReadOnly(True)
        self.visor_descripcion.setMinimumHeight(120)
        layout.addWidget(self.visor_descripcion, 1)

        pie = QHBoxLayout()
        puede_eliminar = obtener_permisos_usuario(usuario).get("acceso_eliminar_reportes", False)
        self.btn_eliminar = QPushButton("ELIMINAR REPORTE")
        self.btn_eliminar.setCursor(Qt.PointingHandCursor)
        self.btn_eliminar.setMinimumHeight(40)
        self.btn_eliminar.setVisible(puede_eliminar)
        self.btn_eliminar.setStyleSheet("QPushButton { background:#DC2626;color:white;border:none;border-radius:8px;padding:10px 18px;font-weight:bold; } QPushButton:hover { background:#B91C1C; }")
        self.btn_eliminar.clicked.connect(self.eliminar_reporte_seleccionado)
        pie.addWidget(self.btn_eliminar)

        self.btn_atendido = QPushButton("✓  MARCAR REPORTE ATENDIDO")
        self.btn_atendido.setCursor(Qt.PointingHandCursor)
        self.btn_atendido.setMinimumHeight(40)
        self.btn_atendido.setStyleSheet("QPushButton{background:#16A34A;color:white;border:0;border-radius:8px;padding:10px 18px;font-weight:bold;} QPushButton:hover{background:#15803D;}")
        self.btn_atendido.clicked.connect(self.marcar_reporte_atendido)
        pie.addWidget(self.btn_atendido)
        pie.addStretch()
        btn_cerrar = QPushButton("CERRAR")
        btn_cerrar.setCursor(Qt.PointingHandCursor)
        btn_cerrar.setMinimumHeight(40)
        btn_cerrar.setStyleSheet("""
            QPushButton {
                background-color: #2563EB;
                color: white;
                border: none;
                border-radius: 8px;
                padding: 10px 20px;
                font-weight: bold;
            }
            QPushButton:hover { background-color: #1D4ED8; }
        """)
        btn_cerrar.clicked.connect(self.accept)
        pie.addWidget(btn_cerrar)
        layout.addLayout(pie)

        self.cargar_reportes()

    def cargar_reportes(self):
        reportes = obtener_reportes_fallas()
        pendientes = sum(1 for r in reportes if (r["estado"] or "Pendiente") != "Resuelto")
        self.lbl_contador.setText(f"{len(reportes)} REPORTES ({pendientes} PENDIENTES)")
        self.tabla.setRowCount(len(reportes))
        for fila, rep in enumerate(reportes):
            estado_txt = "Atendido" if (rep["estado"] or "Pendiente") == "Resuelto" else (rep["estado"] or "Pendiente")
            valores = [
                str(rep["id"]),
                rep["fecha_generacion"],
                rep["reportado_por"] or "No especificado",
                estado_txt,
                rep["descripcion"],
            ]
            for col, val in enumerate(valores):
                item = QTableWidgetItem(str(val))
                item.setData(Qt.UserRole, rep["id"])
                if col in (0, 1, 3):
                    item.setTextAlignment(Qt.AlignCenter)
                if col == 3:
                    item.setForeground(QColor("#15803D") if estado_txt == "Resuelto" else QColor("#B45309"))
                else:
                    item.setForeground(QColor("#172B4D"))
                self.tabla.setItem(fila, col, item)
        if reportes:
            self.tabla.selectRow(0)
        else:
            self.visor_descripcion.setPlainText("No hay reportes registrados.")

    def mostrar_detalle_seleccionado(self, fila, col, prev_f, prev_c):
        if fila < 0:
            return
        rep_id = self.tabla.item(fila, 0).data(Qt.UserRole)
        rep = obtener_reporte_por_id(rep_id)
        if rep:
            estado = "Atendido" if (rep["estado"] or "Pendiente") == "Resuelto" else (rep["estado"] or "Pendiente")
            res = rep["fecha_resolucion"] or "—"
            self.visor_descripcion.setPlainText(
                f"Reporte #{rep['id']}  |  Fecha: {rep['fecha_generacion']}  |  "
                f"Reportado por: {rep['reportado_por'] or 'No especificado'}\n"
                f"Estado: {estado}  |  Resolución: {res}\n"
                f"------------------------------------------------------------\n"
                f"{rep['descripcion']}"
            )

    def marcar_reporte_atendido(self):
        fila = self.tabla.currentRow()
        if fila < 0:
            QMessageBox.information(self, "Selecciona un reporte", "Selecciona primero un reporte.")
            return
        rep_id = self.tabla.item(fila, 0).data(Qt.UserRole)
        rep = obtener_reporte_por_id(rep_id)
        if rep is None:
            QMessageBox.warning(self, "No encontrado", "El reporte ya no existe.")
            self.cargar_reportes()
            return
        if (rep["estado"] or "Pendiente") == "Resuelto":
            QMessageBox.information(self, "Reporte atendido", "Este reporte ya está marcado como atendido.")
            return
        fecha = marcar_reporte_resuelto(rep_id)
        registrar_actividad(self.usuario, f"Marcó como atendido el reporte #{rep_id}")
        self.cargar_reportes()
        QMessageBox.information(self, "Reporte atendido", f"El reporte #{rep_id} quedó marcado como ATENDIDO.\nFecha: {fecha}")

    def eliminar_reporte_seleccionado(self):
        if not obtener_permisos_usuario(self.usuario).get("acceso_eliminar_reportes", False):
            QMessageBox.warning(self, "Acceso restringido", "No tienes autorización para eliminar reportes.")
            return
        fila = self.tabla.currentRow()
        if fila < 0:
            QMessageBox.information(self, "Selecciona un reporte", "Selecciona primero un reporte.")
            return
        rep_id = self.tabla.item(fila, 0).data(Qt.UserRole)
        rep = obtener_reporte_por_id(rep_id)
        if rep is None:
            QMessageBox.warning(self, "No encontrado", "El reporte ya no existe.")
            self.cargar_reportes()
            return
        respuesta = QMessageBox.question(
            self, "Confirmar eliminación",
            f"¿Deseas eliminar el reporte #{rep_id}?\nEsta acción no se puede deshacer.",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No
        )
        if respuesta != QMessageBox.Yes:
            return
        eliminar_reporte_bd(rep_id)
        registrar_actividad(self.usuario, f"Eliminó el reporte de falla #{rep_id}")
        self.cargar_reportes()
        QMessageBox.information(self, "Reporte eliminado", f"El reporte #{rep_id} fue eliminado correctamente.")


# ==========================================
# VENTANA DE VENTAS (V REGISTRO Y V SUPERVISION)
# ==========================================

class VentanaVentas(QMainWindow):
    """Ventana de ventas con V registro y V supervision (incluye modificar y eliminar)."""

    def __init__(self, usuario="Usuario", sesion_id=None):
        super().__init__()
        self.usuario = usuario
        self.sesion_id = sesion_id
        self.permisos = obtener_permisos_usuario(usuario)

        self.setWindowTitle(f"FRUTERÍA ANDRADE - Ventas ({usuario})")
        self.setMinimumSize(860, 580)

        self._monto_pendiente = None
        self._descripcion_pendiente = ""

        central = FondoConLogo()
        self.setCentralWidget(central)

        principal = QVBoxLayout(central)
        principal.setContentsMargins(0, 0, 0, 0)
        principal.setSpacing(0)

        encabezado = QFrame()
        encabezado.setFixedHeight(82)
        encabezado.setStyleSheet("background-color: #14243A;")

        header = QHBoxLayout(encabezado)
        header.setContentsMargins(28, 10, 28, 10)

        titulos = QVBoxLayout()
        titulo = QLabel("MÓDULO DE VENTAS")
        titulo.setStyleSheet("color: white; font-size: 22px; font-weight: bold;")
        subtitulo = QLabel(f"SESIÓN ACTIVA: {usuario.upper()}  |  FRUTERÍA ANDRADE")
        subtitulo.setStyleSheet("color: #A9BCD3; font-size: 10px; letter-spacing: 2px;")
        titulos.addWidget(titulo)
        titulos.addWidget(subtitulo)

        btn_regresar = QPushButton("←  Regresar")
        btn_regresar.setCursor(Qt.PointingHandCursor)
        btn_regresar.setStyleSheet("""
            QPushButton {
                background-color: #2563EB;
                color: white;
                border: none;
                border-radius: 8px;
                padding: 11px 16px;
                font-weight: bold;
            }
            QPushButton:hover {
                background-color: #1D4ED8;
            }
        """)
        btn_regresar.clicked.connect(self.regresar)

        header.addLayout(titulos)
        header.addStretch()
        header.addWidget(btn_regresar)
        principal.addWidget(encabezado)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet("QScrollArea { background: transparent; border: none; }")

        contenido = QWidget()
        contenido.setStyleSheet("background: transparent;")
        layout = QVBoxLayout(contenido)
        layout.setContentsMargins(28, 20, 28, 22)
        layout.setSpacing(16)

        barra_modos = QHBoxLayout()
        barra_modos.setSpacing(16)

        self.btn_v_registro = QPushButton("🧾  V registro")
        self.btn_v_registro.setCheckable(True)
        self.btn_v_registro.setFixedHeight(52)
        self.btn_v_registro.setCursor(Qt.PointingHandCursor)
        self.btn_v_registro.clicked.connect(lambda: self.cambiar_vista("registro"))

        puede_supervision = self.permisos.get("acceso_v_supervision", False)
        self.btn_v_supervision = QPushButton(
            "👁  V supervision" if puede_supervision else "🔒  V supervision (Sin acceso)"
        )
        self.btn_v_supervision.setCheckable(True)
        self.btn_v_supervision.setFixedHeight(52)
        self.btn_v_supervision.setEnabled(puede_supervision)
        self.btn_v_supervision.setCursor(
            Qt.PointingHandCursor if puede_supervision else Qt.ForbiddenCursor
        )
        self.btn_v_supervision.clicked.connect(lambda: self.cambiar_vista("supervision"))

        barra_modos.addWidget(self.btn_v_registro, 1)
        barra_modos.addWidget(self.btn_v_supervision, 1)
        layout.addLayout(barra_modos)

        self.area_registro = self._construir_area_registro()
        layout.addWidget(self.area_registro)

        self.area_supervision = self._construir_area_supervision()
        layout.addWidget(self.area_supervision, 1)

        scroll.setWidget(contenido)
        principal.addWidget(scroll, 1)

        if self.permisos.get("acceso_v_registro", True):
            self.cambiar_vista("registro")
        elif puede_supervision:
            self.cambiar_vista("supervision")
        else:
            self.area_registro.setVisible(False)
            self.area_supervision.setVisible(False)
            QMessageBox.warning(
                self, "Sin permisos",
                "Tu usuario no tiene habilitado V registro ni V supervision."
            )

    def _construir_area_registro(self):
        marco = QFrame()
        marco.setStyleSheet("""
            QFrame {
                background-color: #FFFFFF;
                border: 1px solid #CBD5E1;
                border-radius: 16px;
            }
            QLabel {
                color: #172B4D;
                background: transparent;
            }
        """)
        lay = QVBoxLayout(marco)
        lay.setContentsMargins(28, 22, 28, 22)
        lay.setSpacing(14)

        lbl_titulo = QLabel("V REGISTRO — REGISTRAR NUEVA VENTA")
        lbl_titulo.setStyleSheet("font-size: 20px; font-weight: 800; color: #172B4D;")
        lay.addWidget(lbl_titulo)

        self.panel_captura = QWidget()
        cap_lay = QVBoxLayout(self.panel_captura)
        cap_lay.setContentsMargins(0, 0, 0, 0)
        cap_lay.setSpacing(12)

        lbl_monto = QLabel("MONTO ($)")
        lbl_monto.setStyleSheet("font-size: 13px; font-weight: 700; color: #334155;")
        self.entrada_monto = QLineEdit()
        self.entrada_monto.setPlaceholderText("Ej. 150.00")
        self.entrada_monto.setMinimumHeight(44)
        self.entrada_monto.setStyleSheet("""
            QLineEdit {
                background-color: #F8FAFC;
                color: #172B4D;
                border: 1px solid #CBD5E1;
                border-radius: 9px;
                padding: 8px 12px;
                font-size: 14px;
            }
            QLineEdit:focus { border: 1px solid #2563EB; background-color: #FFFFFF; }
        """)

        lbl_desc = QLabel("DESCRIPCIÓN")
        lbl_desc.setStyleSheet("font-size: 13px; font-weight: 700; color: #334155;")
        self.texto_descripcion = QTextEdit()
        self.texto_descripcion.setPlaceholderText("Describe los productos o detalles de la venta...")
        self.texto_descripcion.setMinimumHeight(110)
        self.texto_descripcion.setStyleSheet("""
            QTextEdit {
                background-color: #F8FAFC;
                color: #172B4D;
                border: 1px solid #CBD5E1;
                border-radius: 9px;
                padding: 10px 12px;
                font-size: 13px;
            }
            QTextEdit:focus { border: 1px solid #2563EB; background-color: #FFFFFF; }
        """)

        self.btn_guardar_venta = QPushButton("GUARDAR")
        self.btn_guardar_venta.setFixedHeight(44)
        self.btn_guardar_venta.setCursor(Qt.PointingHandCursor)
        self.btn_guardar_venta.setStyleSheet("""
            QPushButton {
                background-color: #2563EB;
                color: white;
                border: none;
                border-radius: 9px;
                padding: 10px 22px;
                font-size: 13px;
                font-weight: bold;
            }
            QPushButton:hover { background-color: #1D4ED8; }
        """)
        self.btn_guardar_venta.clicked.connect(self.preparar_confirmacion)

        cap_lay.addWidget(lbl_monto)
        cap_lay.addWidget(self.entrada_monto)
        cap_lay.addWidget(lbl_desc)
        cap_lay.addWidget(self.texto_descripcion)
        cap_lay.addWidget(self.btn_guardar_venta, alignment=Qt.AlignRight)

        lay.addWidget(self.panel_captura)

        self.panel_confirmacion = QFrame()
        self.panel_confirmacion.setVisible(False)
        self.panel_confirmacion.setStyleSheet("""
            QFrame {
                background-color: #EFF6FF;
                border: 1px solid #BFDBFE;
                border-radius: 12px;
            }
        """)
        conf_lay = QVBoxLayout(self.panel_confirmacion)
        conf_lay.setContentsMargins(20, 16, 20, 16)
        conf_lay.setSpacing(10)

        lbl_conf_tit = QLabel("REVISIÓN DEL REGISTRO DE VENTA")
        lbl_conf_tit.setStyleSheet("font-size: 15px; font-weight: 800; color: #1E40AF;")

        self.lbl_resumen_monto = QLabel()
        self.lbl_resumen_monto.setStyleSheet("font-size: 14px; font-weight: 700; color: #172B4D;")

        self.lbl_resumen_desc = QLabel()
        self.lbl_resumen_desc.setWordWrap(True)
        self.lbl_resumen_desc.setStyleSheet("font-size: 13px; color: #334155;")

        fila_botones_conf = QHBoxLayout()
        fila_botones_conf.setSpacing(12)

        self.btn_regresar_editar = QPushButton("←  REGRESAR A EDITAR")
        self.btn_regresar_editar.setFixedHeight(42)
        self.btn_regresar_editar.setCursor(Qt.PointingHandCursor)
        self.btn_regresar_editar.setStyleSheet("""
            QPushButton {
                background-color: #E2E8F0;
                color: #172B4D;
                border: none;
                border-radius: 8px;
                padding: 10px 18px;
                font-weight: bold;
            }
            QPushButton:hover { background-color: #CBD5E1; }
        """)
        self.btn_regresar_editar.clicked.connect(self.regresar_a_editar)

        self.btn_confirmar_venta = QPushButton("✓  CONFIRMAR")
        self.btn_confirmar_venta.setFixedHeight(42)
        self.btn_confirmar_venta.setCursor(Qt.PointingHandCursor)
        self.btn_confirmar_venta.setStyleSheet("""
            QPushButton {
                background-color: #16A34A;
                color: white;
                border: none;
                border-radius: 8px;
                padding: 10px 22px;
                font-weight: bold;
            }
            QPushButton:hover { background-color: #15803D; }
        """)
        self.btn_confirmar_venta.clicked.connect(self.confirmar_venta)

        fila_botones_conf.addStretch()
        fila_botones_conf.addWidget(self.btn_regresar_editar)
        fila_botones_conf.addWidget(self.btn_confirmar_venta)

        conf_lay.addWidget(lbl_conf_tit)
        conf_lay.addWidget(self.lbl_resumen_monto)
        conf_lay.addWidget(self.lbl_resumen_desc)
        conf_lay.addLayout(fila_botones_conf)

        lay.addWidget(self.panel_confirmacion)

        return marco

    def _construir_area_supervision(self):
        marco = QFrame()
        marco.setStyleSheet("""
            QFrame {
                background-color: #FFFFFF;
                border: 1px solid #CBD5E1;
                border-radius: 16px;
            }
            QLabel {
                color: #172B4D;
                background: transparent;
            }
            QTableWidget {
                background-color: #FFFFFF;
                alternate-background-color: #F8FAFC;
                color: #172B4D;
                gridline-color: #E2E8F0;
                border: 1px solid #CBD5E1;
                border-radius: 8px;
                selection-background-color: #DBEAFE;
                selection-color: #172B4D;
                font-size: 13px;
            }
            QHeaderView::section {
                background-color: #14243A;
                color: white;
                padding: 11px 8px;
                border: none;
                font-weight: bold;
            }
        """)
        lay = QVBoxLayout(marco)
        lay.setContentsMargins(24, 20, 24, 20)
        lay.setSpacing(12)

        enc = QHBoxLayout()
        lbl_tit = QLabel("V SUPERVISION — HISTORIAL DE VENTAS REGISTRADAS")
        lbl_tit.setStyleSheet("font-size: 19px; font-weight: 800; color: #172B4D;")

        btn_actualizar = QPushButton("↻  ACTUALIZAR")
        btn_actualizar.setCursor(Qt.PointingHandCursor)
        btn_actualizar.setStyleSheet("""
            QPushButton {
                background-color: #2563EB;
                color: white;
                border: none;
                border-radius: 8px;
                padding: 8px 14px;
                font-weight: bold;
            }
            QPushButton:hover { background-color: #1D4ED8; }
        """)
        btn_actualizar.clicked.connect(self.cargar_tabla_supervision)

        enc.addWidget(lbl_tit)
        enc.addStretch()
        enc.addWidget(btn_actualizar)
        lay.addLayout(enc)

        self.tabla_supervision = QTableWidget(0, 4)
        self.tabla_supervision.setHorizontalHeaderLabels([
            "MONTO", "QUIEN LA HIZO (SESIÓN)", "DESCRIPCIÓN", "FECHA DE REGISTRO"
        ])
        self.tabla_supervision.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.tabla_supervision.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.tabla_supervision.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.tabla_supervision.setSelectionMode(QAbstractItemView.SingleSelection)
        self.tabla_supervision.verticalHeader().setVisible(False)
        self.tabla_supervision.setAlternatingRowColors(True)
        lay.addWidget(self.tabla_supervision, 1)

        barra_acciones_sup = QHBoxLayout()
        barra_acciones_sup.setSpacing(12)

        btn_modificar_venta = QPushButton("✎  MODIFICAR VENTA")
        btn_modificar_venta.setCursor(Qt.PointingHandCursor)
        btn_modificar_venta.setFixedHeight(42)
        btn_modificar_venta.setStyleSheet("""
            QPushButton {
                background-color: #D97706;
                color: white;
                border: none;
                border-radius: 8px;
                padding: 10px 18px;
                font-weight: bold;
            }
            QPushButton:hover { background-color: #B45309; }
        """)
        btn_modificar_venta.clicked.connect(self.modificar_venta_seleccionada)

        btn_eliminar_venta = QPushButton("🗑  ELIMINAR VENTA")
        btn_eliminar_venta.setCursor(Qt.PointingHandCursor)
        btn_eliminar_venta.setFixedHeight(42)
        btn_eliminar_venta.setStyleSheet("""
            QPushButton {
                background-color: #DC2626;
                color: white;
                border: none;
                border-radius: 8px;
                padding: 10px 18px;
                font-weight: bold;
            }
            QPushButton:hover { background-color: #B91C1C; }
        """)
        btn_eliminar_venta.clicked.connect(self.eliminar_venta_seleccionada)

        barra_acciones_sup.addStretch()
        barra_acciones_sup.addWidget(btn_modificar_venta)
        barra_acciones_sup.addWidget(btn_eliminar_venta)
        lay.addLayout(barra_acciones_sup)

        return marco

    def _venta_seleccionada_id(self):
        fila = self.tabla_supervision.currentRow()
        if fila < 0:
            QMessageBox.information(self, "Selecciona una venta", "Selecciona primero un registro de venta de la tabla.")
            return None
        item = self.tabla_supervision.item(fila, 0)
        return item.data(Qt.UserRole) if item else None

    def modificar_venta_seleccionada(self):
        if not self.permisos.get("acceso_v_supervision", False):
            return
        venta_id = self._venta_seleccionada_id()
        if venta_id is None:
            return

        fila = self.tabla_supervision.currentRow()
        monto_actual_txt = self.tabla_supervision.item(fila, 0).text().replace("$", "").replace(",", "").strip()
        desc_actual = self.tabla_supervision.item(fila, 2).text()

        dlg = QDialog(self)
        dlg.setWindowTitle(f"Modificar Venta #{venta_id}")
        dlg.setMinimumWidth(440)
        dlg.setStyleSheet("""
            QDialog { background-color: #FFFFFF; color: #172B4D; }
            QLabel { color: #172B4D; font-weight: bold; }
            QLineEdit, QTextEdit {
                background-color: #F8FAFC;
                color: #172B4D;
                border: 1px solid #CBD5E1;
                border-radius: 8px;
                padding: 8px;
            }
        """)
        form = QVBoxLayout(dlg)
        form.setContentsMargins(20, 20, 20, 18)
        form.setSpacing(10)

        form.addWidget(QLabel("NUEVO MONTO ($):"))
        inp_monto = QLineEdit(monto_actual_txt)
        form.addWidget(inp_monto)

        form.addWidget(QLabel("NUEVA DESCRIPCIÓN:"))
        inp_desc = QTextEdit()
        inp_desc.setPlainText(desc_actual)
        inp_desc.setMinimumHeight(90)
        form.addWidget(inp_desc)

        btns = QDialogButtonBox(QDialogButtonBox.Save | QDialogButtonBox.Cancel)
        for b in btns.buttons():
            b.setStyleSheet(
                "background-color: #2563EB; color: white; border: none; "
                "border-radius: 7px; padding: 8px 16px; font-weight: bold;"
            )
        btns.accepted.connect(dlg.accept)
        btns.rejected.connect(dlg.reject)
        form.addWidget(btns)

        if dlg.exec() != QDialog.Accepted:
            return

        try:
            nuevo_monto = float(inp_monto.text().strip().replace(",", "."))
            if nuevo_monto <= 0:
                raise ValueError
        except ValueError:
            QMessageBox.warning(self, "Monto inválido", "Ingresa un monto numérico mayor a 0.")
            return

        nueva_desc = inp_desc.toPlainText().strip()
        if not nueva_desc:
            QMessageBox.warning(self, "Descripción requerida", "La descripción no puede quedar vacía.")
            return

        modificar_venta_bd(venta_id, nuevo_monto, nueva_desc)
        registrar_actividad(self.usuario, f"Modificó la venta #{venta_id} a ${nuevo_monto:,.2f}")
        self.cargar_tabla_supervision()
        QMessageBox.information(self, "Venta actualizada", "El registro de venta se actualizó correctamente.")

    def eliminar_venta_seleccionada(self):
        if not self.permisos.get("acceso_v_supervision", False):
            return
        venta_id = self._venta_seleccionada_id()
        if venta_id is None:
            return

        fila = self.tabla_supervision.currentRow()
        monto_txt = self.tabla_supervision.item(fila, 0).text()
        desc_txt = self.tabla_supervision.item(fila, 2).text()

        resp = QMessageBox.question(
            self,
            "Eliminar venta",
            f"¿Deseas eliminar esta venta del historial?\n\nMonto: {monto_txt}\nDescripción: {desc_txt}",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No
        )
        if resp != QMessageBox.Yes:
            return

        eliminar_venta_bd(venta_id)
        registrar_actividad(self.usuario, f"Eliminó la venta #{venta_id} ({monto_txt})")
        self.cargar_tabla_supervision()
        QMessageBox.information(self, "Venta eliminada", "El registro fue eliminado del historial y actualizado en el documento.")

    def cambiar_vista(self, modo):
        if modo == "supervision" and not self.permisos.get("acceso_v_supervision", False):
            QMessageBox.warning(
                self, "Acceso restringido",
                "No tienes permiso habilitado para acceder a V supervision."
            )
            return

        if modo == "registro" and not self.permisos.get("acceso_v_registro", True):
            QMessageBox.warning(
                self, "Acceso restringido",
                "No tienes permiso habilitado para acceder a V registro."
            )
            return

        es_reg = modo == "registro"
        self.btn_v_registro.setChecked(es_reg)
        self.btn_v_supervision.setChecked(not es_reg)

        self.btn_v_registro.setStyleSheet(
            "QPushButton { background-color: #2563EB; color: white; border: none; "
            "border-radius: 10px; font-size: 14px; font-weight: 800; }"
            if es_reg else
            "QPushButton { background-color: #E2E8F0; color: #334155; border: 1px solid #CBD5E1; "
            "border-radius: 10px; font-size: 14px; font-weight: 700; }"
        )

        if not self.permisos.get("acceso_v_supervision", False):
            self.btn_v_supervision.setStyleSheet(
                "QPushButton:disabled { background-color: #E2E8F0; color: #94A3B8; "
                "border: 1px solid #CBD5E1; border-radius: 10px; font-size: 14px; font-weight: 700; }"
            )
        else:
            self.btn_v_supervision.setStyleSheet(
                "QPushButton { background-color: #0F766E; color: white; border: none; "
                "border-radius: 10px; font-size: 14px; font-weight: 800; }"
                if not es_reg else
                "QPushButton { background-color: #E2E8F0; color: #334155; border: 1px solid #CBD5E1; "
                "border-radius: 10px; font-size: 14px; font-weight: 700; }"
            )

        self.area_registro.setVisible(es_reg)
        self.area_supervision.setVisible(not es_reg)

        if not es_reg:
            registrar_actividad(self.usuario, "Consultó V supervision en Ventas")
            self.cargar_tabla_supervision()
        else:
            registrar_actividad(self.usuario, "Abrió V registro en Ventas")

    def preparar_confirmacion(self):
        texto_monto = self.entrada_monto.text().strip().replace(",", ".")
        descripcion = self.texto_descripcion.toPlainText().strip()

        try:
            monto = float(texto_monto)
        except ValueError:
            QMessageBox.warning(self, "Monto inválido", "Ingresa un monto numérico válido mayor a 0.")
            self.entrada_monto.setFocus()
            return

        if monto <= 0:
            QMessageBox.warning(self, "Monto inválido", "El monto debe ser mayor a 0.")
            self.entrada_monto.setFocus()
            return

        if not descripcion:
            QMessageBox.warning(self, "Descripción requerida", "Escribe una descripción para la venta.")
            self.texto_descripcion.setFocus()
            return

        self._monto_pendiente = monto
        self._descripcion_pendiente = descripcion

        self.lbl_resumen_monto.setText(f"Monto: ${monto:,.2f}")
        self.lbl_resumen_desc.setText(f"Descripción: {descripcion}")

        self.panel_captura.setVisible(False)
        self.panel_confirmacion.setVisible(True)

    def regresar_a_editar(self):
        self.panel_confirmacion.setVisible(False)
        self.panel_captura.setVisible(True)
        self.entrada_monto.setFocus()

    def confirmar_venta(self):
        if self._monto_pendiente is None or not self._descripcion_pendiente:
            self.regresar_a_editar()
            return

        fecha_reg = registrar_venta_bd(
            self._monto_pendiente, self._descripcion_pendiente, self.usuario
        )
        registrar_actividad(
            self.usuario,
            f"Registró venta de ${self._monto_pendiente:,.2f}: {self._descripcion_pendiente}"
        )

        self._monto_pendiente = None
        self._descripcion_pendiente = ""
        self.entrada_monto.clear()
        self.texto_descripcion.clear()
        self.panel_confirmacion.setVisible(False)
        self.panel_captura.setVisible(True)

        if self.permisos.get("acceso_v_supervision", False):
            self.cargar_tabla_supervision()

        QMessageBox.information(
            self, "Venta confirmada",
            f"La venta fue registrada correctamente.\n\n"
            f"Sesión / Usuario: {self.usuario}\n"
            f"Fecha: {fecha_reg}"
        )

    def cargar_tabla_supervision(self):
        if not self.permisos.get("acceso_v_supervision", False):
            self.tabla_supervision.setRowCount(0)
            return

        filas = obtener_ventas_bd()
        self.tabla_supervision.setRowCount(len(filas))
        for r, v in enumerate(filas):
            valores = [
                f"${float(v['monto']):,.2f}",
                v["usuario"],
                v["descripcion"],
                v["fecha_registro"],
            ]
            for c, val in enumerate(valores):
                item = QTableWidgetItem(str(val))
                item.setData(Qt.UserRole, v["id"])
                item.setTextAlignment(Qt.AlignCenter if c in (0, 1, 3) else Qt.AlignLeft | Qt.AlignVCenter)
                item.setForeground(QColor("#172B4D"))
                self.tabla_supervision.setItem(r, c, item)

    def regresar(self):
        abrir_ventana_exclusiva(VentanaPrincipal(self.usuario, self.sesion_id), maximizar=True)

    def closeEvent(self, event):
        if not self.property("_cerrando_por_navegacion"):
            self.regresar()
        event.accept()


# ==========================================
# VENTANA DE REPORTE DE FALLA
# ==========================================

class VentanaReporteFalla(QDialog):
    """Ventana para redactar y generar un reporte de falla con fecha de generación."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Frutería Andrade | Generar Reporte de Falla")
        self.setMinimumSize(620, 460)
        ajustar_a_pantalla(self, 0.55, 0.65, 580, 440)
        self.setStyleSheet("""
            QDialog {
                background-color: #F1F5F9;
                color: #172B4D;
            }
            QFrame#tarjetaReporte {
                background-color: #FFFFFF;
                border: 1px solid #E2E8F0;
                border-radius: 16px;
            }
            QLabel#tituloReporte {
                color: #172B4D;
                font-size: 22px;
                font-weight: 800;
            }
            QLabel#subtituloReporte {
                color: #64748B;
                font-size: 13px;
            }
            QLabel#etiquetaCampo {
                color: #334155;
                font-size: 12px;
                font-weight: 700;
            }
            QLineEdit, QTextEdit {
                background-color: #F8FAFC;
                color: #172B4D;
                border: 1px solid #CBD5E1;
                border-radius: 9px;
                padding: 10px 12px;
                font-size: 13px;
            }
            QLineEdit:focus, QTextEdit:focus {
                border: 1px solid #2563EB;
                background-color: #FFFFFF;
            }
            QFrame#notaFecha {
                background-color: #EFF6FF;
                border: 1px solid #BFDBFE;
                border-radius: 10px;
            }
            QLabel#textoNota {
                color: #1E40AF;
                font-size: 12px;
                font-weight: 600;
            }
            QPushButton#btnGuardarReporte {
                background-color: #D97706;
                color: #FFFFFF;
                border: none;
                border-radius: 9px;
                padding: 11px 20px;
                font-size: 13px;
                font-weight: 800;
            }
            QPushButton#btnGuardarReporte:hover {
                background-color: #B45309;
            }
            QPushButton#btnCancelarReporte {
                background-color: #E2E8F0;
                color: #334155;
                border: none;
                border-radius: 9px;
                padding: 11px 18px;
                font-size: 13px;
                font-weight: 700;
            }
            QPushButton#btnCancelarReporte:hover {
                background-color: #CBD5E1;
            }
        """)

        layout_externo = QVBoxLayout(self)
        layout_externo.setContentsMargins(24, 24, 24, 24)

        tarjeta = QFrame()
        tarjeta.setObjectName("tarjetaReporte")
        layout = QVBoxLayout(tarjeta)
        layout.setContentsMargins(28, 24, 28, 24)
        layout.setSpacing(12)

        titulo = QLabel("GENERAR REPORTE DE FALLA")
        titulo.setObjectName("tituloReporte")

        subtitulo = QLabel("Describe el problema presentado en el equipo, red o sistema.")
        subtitulo.setObjectName("subtituloReporte")

        layout.addWidget(titulo)
        layout.addWidget(subtitulo)

        lbl_quien = QLabel("NOMBRE O ÁREA (OPCIONAL)")
        lbl_quien.setObjectName("etiquetaCampo")
        self.entrada_quien = QLineEdit()
        self.entrada_quien.setPlaceholderText("Ej. Caja 1, Almacén, Red local...")

        lbl_desc = QLabel("DESCRIPCIÓN DEL PROBLEMA")
        lbl_desc.setObjectName("etiquetaCampo")
        self.texto_descripcion = QTextEdit()
        self.texto_descripcion.setPlaceholderText(
            "Escribe aquí qué ocurrió, cuándo comenzó y cualquier detalle útil..."
        )
        self.texto_descripcion.setMinimumHeight(130)

        layout.addWidget(lbl_quien)
        layout.addWidget(self.entrada_quien)
        layout.addWidget(lbl_desc)
        layout.addWidget(self.texto_descripcion, 1)

        nota_frame = QFrame()
        nota_frame.setObjectName("notaFecha")
        nota_layout = QHBoxLayout(nota_frame)
        nota_layout.setContentsMargins(14, 10, 14, 10)
        self.label_nota = QLabel()
        self.label_nota.setObjectName("textoNota")
        self.label_nota.setWordWrap(True)
        nota_layout.addWidget(self.label_nota)
        layout.addWidget(nota_frame)

        botones = QHBoxLayout()
        botones.addStretch()

        btn_cancelar = QPushButton("Cancelar")
        btn_cancelar.setObjectName("btnCancelarReporte")
        btn_cancelar.setCursor(Qt.PointingHandCursor)
        btn_cancelar.clicked.connect(self.reject)

        btn_guardar = QPushButton("GUARDAR REPORTE")
        btn_guardar.setObjectName("btnGuardarReporte")
        btn_guardar.setCursor(Qt.PointingHandCursor)
        btn_guardar.clicked.connect(self.guardar)

        botones.addWidget(btn_cancelar)
        botones.addWidget(btn_guardar)
        layout.addLayout(botones)

        layout_externo.addWidget(tarjeta)

        self.timer = QTimer(self)
        self.timer.timeout.connect(self.actualizar_nota_fecha)
        self.timer.start(1000)
        self.actualizar_nota_fecha()

    def actualizar_nota_fecha(self):
        ahora_str = datetime.now().strftime("%d/%m/%Y %H:%M:%S")
        self.label_nota.setText(
            f"Nota: Este reporte tendrá registrada automáticamente su fecha de generación "
            f"(fecha y hora actual del sistema: {ahora_str})."
        )

    def guardar(self):
        descripcion = self.texto_descripcion.toPlainText().strip()
        if not descripcion:
            QMessageBox.warning(
                self, "Descripción requerida",
                "Por favor escribe la descripción del problema antes de generar el reporte."
            )
            self.texto_descripcion.setFocus()
            return

        fecha_generacion, ruta_archivo = guardar_reporte_falla(
            descripcion, self.entrada_quien.text()
        )
        QMessageBox.information(
            self, "Reporte generado",
            f"El reporte de falla se guardó correctamente en la carpeta protegida.\n\n"
            f"Fecha de generación: {fecha_generacion}\n"
            f"Documento actualizado: {ruta_archivo.name}"
        )
        self.accept()


# ==========================================
# PREFERENCIA DE APARIENCIA (SOLO PANTALLAS PREVIAS AL LOGIN)
# ==========================================

_ARCHIVO_MODO_APARIENCIA = "preferencia_apariencia.json"

def obtener_modo_oscuro():
    """Devuelve la preferencia guardada; por defecto inicia en modo claro."""
    try:
        ruta = obtener_carpeta_datos() / _ARCHIVO_MODO_APARIENCIA
        if ruta.exists():
            datos = json.loads(ruta.read_text(encoding="utf-8"))
            return bool(datos.get("modo_oscuro", False))
    except Exception:
        pass
    return False

def guardar_modo_oscuro(oscuro):
    """Guarda la preferencia de apariencia para conservarla entre ejecuciones."""
    try:
        ruta = obtener_carpeta_datos() / _ARCHIVO_MODO_APARIENCIA
        temporal = ruta.with_suffix(ruta.suffix + ".tmp")
        temporal.write_text(
            json.dumps({"modo_oscuro": bool(oscuro)}, ensure_ascii=False, indent=2),
            encoding="utf-8"
        )
        temporal.replace(ruta)
        return True
    except Exception:
        return False


# ==========================================
# PANTALLA DE BIENVENIDA (SE MUESTRA UNA SOLA VEZ AL INICIAR)
# ==========================================

class PantallaBienvenida(QMainWindow):
    """Portada de bienvenida; al ingresar pasa al menú de tres opciones."""
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Frutería Andrade | Bienvenida")
        self.setMinimumSize(850, 560)
        ajustar_a_pantalla(self, 0.88, 0.88, 850, 560)

        central = QWidget()
        central.setObjectName("portadaFruteria")
        central.setStyleSheet("""
            QWidget#portadaFruteria {
                background: qlineargradient(x1:0,y1:0,x2:1,y2:1,
                    stop:0 #0B2E23, stop:0.55 #145A3B, stop:1 #09251D);
            }
            QFrame#tarjetaPortada {
                background:#F8F7EF; border:1px solid #D8E5D6;
                border-radius:28px;
            }
            QLabel#marcaPortada { color:#164B35; font-size:30px; font-weight:900; letter-spacing:2px; }
            QLabel#lemaPortada { color:#718477; font-size:12px; font-weight:700; letter-spacing:2px; }
            QLabel#saludoPortada { color:#183D2E; font-size:32px; font-weight:900; }
            QLabel#textoPortada { color:#64756B; font-size:15px; }
            QLabel#relojPortada { color:#1D6546; font-size:22px; font-weight:800; }
            QLabel#fechaPortada { color:#718477; font-size:12px; }
            QLabel#decoracionPortada { color:#B68B3C; font-size:28px; }
            QPushButton#btnIngresarPortada {
                background:#176B45; color:white; border:0; border-radius:18px;
                min-width:260px; min-height:66px; padding:12px 28px;
                font-size:19px; font-weight:900; letter-spacing:2px;
            }
            QPushButton#btnIngresarPortada:hover { background:#21865A; }
            QPushButton#btnIngresarPortada:pressed { background:#105336; }
            QLabel#piePortada { color:#829188; font-size:10px; letter-spacing:1px; }
        """)
        self.setCentralWidget(central)
        self._estilo_base = central.styleSheet()
        exterior = QVBoxLayout(central)
        exterior.setContentsMargins(34, 22, 34, 18)
        fila_superior = QHBoxLayout()
        fila_superior.addStretch(1)
        self.btn_modo = QPushButton()
        self.btn_modo.setCursor(Qt.PointingHandCursor)
        self.btn_modo.setStyleSheet(
            "QPushButton{background:#E8F4EC;color:#14532D;border:1px solid #B7D8C2;"
            "border-radius:12px;padding:9px 15px;font-weight:800;}"
            "QPushButton:hover{background:#D1E9D8;}"
        )
        self.btn_modo.clicked.connect(self.alternar_modo)
        fila_superior.addWidget(self.btn_modo)
        exterior.addLayout(fila_superior)
        exterior.addStretch(1)

        tarjeta = QFrame()
        tarjeta.setObjectName("tarjetaPortada")
        tarjeta.setMaximumWidth(900)
        tarjeta_layout = QVBoxLayout(tarjeta)
        tarjeta_layout.setContentsMargins(52, 38, 52, 34)
        tarjeta_layout.setSpacing(12)

        marca = QHBoxLayout()
        logo = QLabel()
        logo.setFixedSize(92, 72)
        if RUTA_LOGO:
            pix = QPixmap(str(RUTA_LOGO))
            if not pix.isNull():
                logo.setPixmap(pix.scaled(88, 68, Qt.KeepAspectRatio, Qt.SmoothTransformation))
            else:
                logo.setText("FA")
                logo.setStyleSheet("color:#176B45;font-size:30px;font-weight:900;")
        else:
            logo.setText("FA")
            logo.setStyleSheet("color:#176B45;font-size:30px;font-weight:900;")
        marca_texto = QVBoxLayout()
        nombre = QLabel("FRUTERÍA ANDRADE")
        nombre.setObjectName("marcaPortada")
        lema = QLabel("CALIDAD  ·  CONFIANZA  ·  PUNTUALIDAD")
        lema.setObjectName("lemaPortada")
        marca_texto.addWidget(nombre)
        marca_texto.addWidget(lema)
        marca.addWidget(logo)
        marca.addLayout(marca_texto, 1)
        decoracion = QLabel("✦   ❋   ✦")
        decoracion.setObjectName("decoracionPortada")
        marca.addWidget(decoracion)
        tarjeta_layout.addLayout(marca)
        tarjeta_layout.addSpacing(18)

        self.saludo = QLabel()
        self.saludo.setObjectName("saludoPortada")
        self.saludo.setAlignment(Qt.AlignCenter)
        descripcion = QLabel("Nos alegra tenerte aquí.\nTu operación, asistencia y administración en un solo lugar.")
        descripcion.setObjectName("textoPortada")
        descripcion.setAlignment(Qt.AlignCenter)
        tarjeta_layout.addWidget(self.saludo)
        tarjeta_layout.addWidget(descripcion)
        tarjeta_layout.addSpacing(8)

        reloj_fila = QVBoxLayout()
        reloj_fila.setSpacing(2)
        self.reloj_portada = QLabel()
        self.reloj_portada.setObjectName("relojPortada")
        self.reloj_portada.setAlignment(Qt.AlignCenter)
        self.fecha_portada = QLabel()
        self.fecha_portada.setObjectName("fechaPortada")
        self.fecha_portada.setAlignment(Qt.AlignCenter)
        reloj_fila.addWidget(self.reloj_portada)
        reloj_fila.addWidget(self.fecha_portada)
        tarjeta_layout.addLayout(reloj_fila)
        tarjeta_layout.addSpacing(12)

        self.btn_ingresar = QPushButton("INGRESAR   →")
        self.btn_ingresar.setObjectName("btnIngresarPortada")
        self.btn_ingresar.setCursor(Qt.PointingHandCursor)
        self.btn_ingresar.clicked.connect(self.entrar_al_sistema)
        tarjeta_layout.addWidget(self.btn_ingresar, 0, Qt.AlignHCenter)
        tarjeta_layout.addSpacing(14)
        centrado = QHBoxLayout()
        centrado.addStretch(1)
        centrado.addWidget(tarjeta, 1)
        centrado.addStretch(1)
        exterior.addLayout(centrado, 5)
        exterior.addStretch(1)
        fila_pie = QHBoxLayout()
        self.indicador_red_bienvenida = QLabel("●  REVISANDO RED")
        self.indicador_red_bienvenida.setStyleSheet(
            "color:#A9C5B4;background:rgba(8,30,22,90);border:1px solid rgba(169,197,180,55);"
            "border-radius:8px;padding:5px 9px;font-size:10px;font-weight:600;"
        )
        self.indicador_red_bienvenida.setToolTip("Estado de conexión de esta estación con la red")
        fila_pie.addWidget(self.indicador_red_bienvenida, 0, Qt.AlignLeft | Qt.AlignBottom)
        fila_pie.addStretch(1)
        pie = QLabel("Fecha de creacion 26/11/2026  |  Ing. Daniel Morelly")
        pie.setObjectName("piePortada")
        pie.setAlignment(Qt.AlignCenter)
        fila_pie.addWidget(pie, 0, Qt.AlignCenter)
        fila_pie.addStretch(1)
        exterior.addLayout(fila_pie)

        self._pulso = QGraphicsOpacityEffect(self.btn_ingresar)
        self.btn_ingresar.setGraphicsEffect(self._pulso)
        self.animacion_ingresar = QPropertyAnimation(self._pulso, b"opacity", self)
        self.animacion_ingresar.setDuration(1300)
        self.animacion_ingresar.setStartValue(0.82)
        self.animacion_ingresar.setEndValue(1.0)
        self.animacion_ingresar.setEasingCurve(QEasingCurve.InOutSine)
        self.animacion_ingresar.setLoopCount(-1)
        self.animacion_ingresar.start()

        self.reloj_timer = QTimer(self)
        self.reloj_timer.timeout.connect(self.actualizar_portada)
        self.reloj_timer.start(1000)
        self.actualizar_portada()
        self.timer_red_bienvenida = QTimer(self)
        self.timer_red_bienvenida.timeout.connect(self.actualizar_indicador_red_bienvenida)
        self.timer_red_bienvenida.start(2000)
        QTimer.singleShot(0, self.actualizar_indicador_red_bienvenida)
        self._modo_oscuro = obtener_modo_oscuro()
        self.aplicar_modo()

    def salir_del_sistema(self):
        """Usa la misma confirmación de cierre que la X de BASE."""
        if not es_terminal_checador():
            confirmacion = QMessageBox(
                QMessageBox.Warning,
                "Confirmar cierre de BASE",
                "¿Estás seguro de que deseas cerrar por completo el programa BASE?\n\n"
                "Al cerrarlo se perderá la comunicación entre el CHECADOR y la "
                "base de datos central. Los registros y la sincronización no "
                "podrán comunicarse con BASE hasta que vuelva a abrirse.",
                QMessageBox.NoButton,
                self
            )
            boton_cerrar = confirmacion.addButton(
                "SÍ, CERRAR BASE", QMessageBox.AcceptRole
            )
            boton_seguir = confirmacion.addButton(
                "SEGUIR TRABAJANDO", QMessageBox.RejectRole
            )
            confirmacion.setDefaultButton(boton_seguir)
            confirmacion.exec()
            if confirmacion.clickedButton() != boton_cerrar:
                return

        app = QApplication.instance()
        if app is not None:
            for ventana in app.topLevelWidgets():
                if isinstance(ventana, QWidget):
                    ventana.setProperty("_cerrando_por_navegacion", True)
            app.quit()

    def aplicar_modo(self):
        oscuro = bool(getattr(self, "_modo_oscuro", obtener_modo_oscuro()))
        self.btn_modo.setText("☀  CAMBIAR A MODO CLARO" if oscuro else "☾  CAMBIAR A MODO OSCURO")
        central = self.centralWidget()
        central.setStyleSheet(self._estilo_base)
        if oscuro:
            central.setStyleSheet(self._estilo_base + """
                QWidget#portadaFruteria { background:qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 #071B15,stop:0.55 #103B2A,stop:1 #061710); }
                QFrame#tarjetaPortada { background:#172C23; border:1px solid #315844; }
                QLabel#marcaPortada { color:#D7F5E2; }
                QLabel#lemaPortada, QLabel#textoPortada, QLabel#fechaPortada, QLabel#piePortada { color:#A9C5B4; }
                QLabel#saludoPortada { color:#E7F8ED; }
                QLabel#relojPortada { color:#86E2AD; }
            """)
        self.btn_modo.setStyleSheet(
            "QPushButton{background:#263F33;color:#E8FFF0;border:1px solid #547B62;border-radius:12px;padding:10px 16px;font-weight:800;}"
            "QPushButton:hover{background:#365B46;}"
            if oscuro else
            "QPushButton{background:#E8F4EC;color:#14532D;border:1px solid #B7D8C2;border-radius:12px;padding:10px 16px;font-weight:800;}"
            "QPushButton:hover{background:#D1E9D8;}"
        )

    def alternar_modo(self):
        self._modo_oscuro = not bool(getattr(self, "_modo_oscuro", obtener_modo_oscuro()))
        guardar_modo_oscuro(self._modo_oscuro)
        self.aplicar_modo()

    def actualizar_portada(self):
        ahora = datetime.now()
        hora = ahora.hour
        saludo = "¡Buenos días!" if 5 <= hora < 12 else ("¡Buenas tardes!" if 12 <= hora < 19 else "¡Buenas noches!")
        self.saludo.setText(saludo)
        self.reloj_portada.setText(ahora.strftime("%H:%M:%S"))
        dias = ["lunes", "martes", "miércoles", "jueves", "viernes", "sábado", "domingo"]
        meses = ["enero", "febrero", "marzo", "abril", "mayo", "junio", "julio", "agosto", "septiembre", "octubre", "noviembre", "diciembre"]
        self.fecha_portada.setText(f"{dias[ahora.weekday()].capitalize()} {ahora.day} de {meses[ahora.month-1]} de {ahora.year}")

    def actualizar_indicador_red_bienvenida(self):
        """Comprueba la conexi?n en segundo plano sin congelar la pantalla."""
        ruta_cfg = (obtener_ruta_base() / "red_config.json")

        if not ruta_cfg.exists() or enviar_heartbeat is None:
            self.indicador_red_bienvenida.setText("?  RED NO CONFIGURADA")
            self.indicador_red_bienvenida.setStyleSheet(
                "color:#FDE68A;background:rgba(70,55,15,100);border-radius:8px;padding:5px 9px;font-size:10px;"
            )
            return

        if not hasattr(self, "_heartbeat_lock"):
            self._heartbeat_lock = threading.Lock()
            self._heartbeat_en_curso = False
            self._heartbeat_resultado = None

        with self._heartbeat_lock:
            resultado = self._heartbeat_resultado
            self._heartbeat_resultado = None

            iniciar = not self._heartbeat_en_curso
            if iniciar:
                self._heartbeat_en_curso = True

        if resultado is not None:
            if resultado[0]:
                total = resultado[1]
                self.indicador_red_bienvenida.setText(
                    f"?  EN RED ? {total} EQUIPO(S)"
                )
                self.indicador_red_bienvenida.setStyleSheet(
                    "color:#C7E8D2;background:rgba(20,83,45,105);border:1px solid rgba(134,226,173,65);"
                    "border-radius:8px;padding:5px 9px;font-size:10px;font-weight:600;"
                )
            else:
                self.indicador_red_bienvenida.setText("?  SIN CONEXI?N")
                self.indicador_red_bienvenida.setStyleSheet(
                    "color:#FECACA;background:rgba(127,29,29,105);border-radius:8px;padding:5px 9px;font-size:10px;"
                )

        if iniciar:
            def trabajo():
                try:
                    respuesta = enviar_heartbeat(ruta_cfg)
                    resultado_trabajo = (
                        True,
                        int(respuesta.get("conectadas", 0))
                    )
                except Exception:
                    resultado_trabajo = (False, None)

                with self._heartbeat_lock:
                    self._heartbeat_resultado = resultado_trabajo
                    self._heartbeat_en_curso = False

            hilo = threading.Thread(
                target=trabajo,
                name="HeartbeatBienvenida",
                daemon=True
            )

            try:
                hilo.start()
            except Exception:
                with self._heartbeat_lock:
                    self._heartbeat_en_curso = False

    def entrar_al_sistema(self):
        if hasattr(self, "timer_red_bienvenida"):
            self.timer_red_bienvenida.stop()
        self.reloj_timer.stop()
        self.animacion_ingresar.stop()
        abrir_ventana_exclusiva(PantallaInicio(), maximizar=False)

    def closeEvent(self, event):
        if not self.property("_cerrando_por_navegacion"):
            QApplication.quit()
        event.accept()


# ==========================================
# PANTALLA PRINCIPAL DE INICIO (3 BOTONES)
# ==========================================

class PantallaInicio(QMainWindow):
    """Pantalla principal con botones para Iniciar Sesión, Registrar Entradas y Salidas y Generar Reporte de Falla."""

    def __init__(self):
        super().__init__()
        self.setWindowTitle("Frutería Andrade | Pantalla Principal")
        self.setMinimumSize(900, 600)
        ajustar_a_pantalla(self, 0.85, 0.85, 900, 600)

        central = QWidget()
        central.setObjectName("inicioCentral")
        central.setStyleSheet("""
            QWidget#inicioCentral {
                background-color: #14243A;
            }
            QFrame#tarjetaPrincipal {
                background-color: #FFFFFF;
                border: 1px solid #E2E8F0;
                border-radius: 22px;
            }
            QLabel#tituloSistema {
                color: #FFFFFF;
                font-size: 28px;
                font-weight: 800;
                letter-spacing: 1px;
            }
            QLabel#subtituloSistema {
                color: #C5D4E7;
                font-size: 12px;
                font-weight: 600;
                letter-spacing: 2px;
            }
            QLabel#relojInicio {
                color: #FFFFFF;
                font-size: 24px;
                font-weight: 700;
            }
            QLabel#fechaInicio {
                color: #C5D4E7;
                font-size: 12px;
            }
            QLabel#bienvenidaInicio {
                color: #172B4D;
                font-size: 30px;
                font-weight: 800;
            }
            QLabel#indicacionInicio {
                color: #64748B;
                font-size: 14px;
            }
            QPushButton#btnIniciarSesion, QPushButton#btnEntradasSalidas,
            QPushButton#btnReporteFalla, QPushButton#btnPrecioExistencia {
                color: #FFFFFF;
                border: 1px solid rgba(255,255,255,35);
                border-radius: 18px;
                min-height: 92px;
                font-size: 16px;
                font-weight: 850;
                letter-spacing: 0.4px;
                padding: 16px 18px;
            }
            QPushButton#btnIniciarSesion { background:#2563A6; }
            QPushButton#btnIniciarSesion:hover { background:#347CC5; }
            QPushButton#btnEntradasSalidas { background:#16835A; }
            QPushButton#btnEntradasSalidas:hover { background:#20A06D; }
            QPushButton#btnReporteFalla { background:#B86A18; }
            QPushButton#btnReporteFalla:hover { background:#D18125; }
            QPushButton#btnPrecioExistencia { background:#147C83; }
            QPushButton#btnPrecioExistencia:hover { background:#199AA2; }
            QPushButton#btnPrecioExistencia:pressed { background-color: #115E59; }
            QLabel#pieInicio {
                color: #94A3B8;
                font-size: 11px;
            }
        """)
        self.setCentralWidget(central)
        self._estilo_base = central.styleSheet()

        layout = QVBoxLayout(central)
        layout.setContentsMargins(32, 24, 32, 24)
        layout.setSpacing(18)

        encabezado = QHBoxLayout()
        logo_label = QLabel()
        logo_label.setFixedSize(90, 68)
        if RUTA_LOGO:
            pixmap = QPixmap(str(RUTA_LOGO))
            if not pixmap.isNull():
                logo_label.setPixmap(
                    pixmap.scaled(86, 64, Qt.KeepAspectRatio, Qt.SmoothTransformation)
                )
            else:
                logo_label.setText("FA")
                logo_label.setStyleSheet("color:white;font-size:28px;font-weight:900;")
        else:
            logo_label.setText("FA")
            logo_label.setStyleSheet("color:white;font-size:28px;font-weight:900;")

        titulos = QVBoxLayout()
        titulo = QLabel("FRUTERÍA ANDRADE")
        titulo.setObjectName("tituloSistema")
        subtitulo = QLabel("CONTROL ADMINISTRATIVO Y ASISTENCIA")
        subtitulo.setObjectName("subtituloSistema")
        titulos.addWidget(titulo)
        titulos.addWidget(subtitulo)

        reloj_box = QVBoxLayout()
        reloj_box.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        self.reloj = QLabel()
        self.reloj.setObjectName("relojInicio")
        self.reloj.setAlignment(Qt.AlignRight)
        self.fecha = QLabel()
        self.fecha.setObjectName("fechaInicio")
        self.fecha.setAlignment(Qt.AlignRight)
        reloj_box.addWidget(self.reloj)
        reloj_box.addWidget(self.fecha)

        encabezado.addWidget(logo_label)
        encabezado.addLayout(titulos, 1)
        encabezado.addLayout(reloj_box)
        self.btn_modo = QPushButton()
        self.btn_modo.setCursor(Qt.PointingHandCursor)
        self.btn_modo.clicked.connect(self.alternar_modo)
        encabezado.addWidget(self.btn_modo)
        layout.addLayout(encabezado)

        tarjeta = QFrame()
        tarjeta.setObjectName("tarjetaPrincipal")
        tarjeta_layout = QVBoxLayout(tarjeta)
        tarjeta_layout.setContentsMargins(46, 34, 46, 30)
        tarjeta_layout.setSpacing(14)

        tarjeta_layout.addStretch(1)

        bienvenida = QLabel("¡Bienvenido a Frutería Andrade!")
        bienvenida.setObjectName("bienvenidaInicio")
        bienvenida.setAlignment(Qt.AlignCenter)

        indicacion = QLabel("Selecciona una opción para continuar:")
        indicacion.setObjectName("indicacionInicio")
        indicacion.setAlignment(Qt.AlignCenter)

        tarjeta_layout.addWidget(bienvenida)
        tarjeta_layout.addWidget(indicacion)
        tarjeta_layout.addSpacing(20)

        # Cuatro accesos principales en una cuadrícula equilibrada, antes del inicio de sesión.
        botones_layout = QGridLayout()
        botones_layout.setHorizontalSpacing(20)
        botones_layout.setVerticalSpacing(18)
        botones_layout.setColumnStretch(0, 1)
        botones_layout.setColumnStretch(1, 1)

        self.btn_iniciar_sesion = QPushButton("🔐 INICIAR SESIÓN")
        self.btn_iniciar_sesion.setObjectName("btnIniciarSesion")
        self.btn_iniciar_sesion.setCursor(Qt.PointingHandCursor)
        self.btn_iniciar_sesion.clicked.connect(self.abrir_iniciar_sesion)

        self.btn_entradas_salidas = QPushButton("🕒 ASISTENCIAS / RETARDOS / FALTAS")
        self.btn_entradas_salidas.setObjectName("btnEntradasSalidas")
        self.btn_entradas_salidas.setCursor(Qt.PointingHandCursor)
        self.btn_entradas_salidas.clicked.connect(self.abrir_entradas_salidas)

        self.btn_reporte_falla = QPushButton("⚠  GENERAR REPORTE DE FALLA")
        self.btn_reporte_falla.setObjectName("btnReporteFalla")
        self.btn_reporte_falla.setCursor(Qt.PointingHandCursor)
        self.btn_reporte_falla.clicked.connect(self.abrir_reporte_falla)

        for boton in (self.btn_iniciar_sesion, self.btn_entradas_salidas,
                      self.btn_reporte_falla):
            boton.setMinimumHeight(96)

        botones_layout.addWidget(self.btn_iniciar_sesion, 0, 0)
        botones_layout.addWidget(self.btn_entradas_salidas, 0, 1)
        botones_layout.addWidget(self.btn_reporte_falla, 1, 0)

        self.btn_precio_existencia = QPushButton("▥  CONSULTAR PRECIO / EXISTENCIA")
        self.btn_precio_existencia.setObjectName("btnPrecioExistencia")
        self.btn_precio_existencia.setCursor(Qt.PointingHandCursor)
        self.btn_precio_existencia.setMinimumHeight(96)
        self.btn_precio_existencia.clicked.connect(self.abrir_precio_existencia)
        botones_layout.addWidget(self.btn_precio_existencia, 1, 1)

        tarjeta_layout.addLayout(botones_layout)
        tarjeta_layout.addSpacing(10)
        self.btn_salir_inicio = QPushButton("SALIR DEL SISTEMA")
        self.btn_salir_inicio.setCursor(Qt.PointingHandCursor)
        self.btn_salir_inicio.setFixedSize(210, 42)
        self.btn_salir_inicio.setStyleSheet("""
            QPushButton { background:#7F1D1D; color:white; border:0;
                border-radius:10px; padding:9px 18px; font-weight:800; }
            QPushButton:hover { background:#991B1B; }
            QPushButton:pressed { background:#641515; }
        """)
        self.btn_salir_inicio.clicked.connect(self.salir_del_sistema)
        tarjeta_layout.addWidget(self.btn_salir_inicio, 0, Qt.AlignHCenter)
        tarjeta_layout.addStretch(2)

        layout.addWidget(tarjeta, 1)
        pie = QLabel("Fecha de creacion 26/11/2026  |  Ing. Daniel Morelly")
        pie.setObjectName("pieInicio")
        pie.setAlignment(Qt.AlignCenter)
        layout.addWidget(pie)

        self.temporizador = QTimer(self)
        self.temporizador.timeout.connect(self.actualizar_reloj)
        self.temporizador.start(1000)
        self.actualizar_reloj()
        self._modo_oscuro = obtener_modo_oscuro()
        self.aplicar_modo()
        self._aviso_red_mostrado = False
        QTimer.singleShot(450, self.verificar_conexion_checador)

    def _confirmar_cierre_base(self):
        """Solicita confirmación antes de cerrar BASE; CHECADOR conserva su flujo."""
        if es_terminal_checador():
            return True

        confirmacion = QMessageBox(
            QMessageBox.Warning,
            "Confirmar cierre de BASE",
            "¿Estás seguro de que deseas cerrar por completo el programa BASE?\n\n"
            "Al cerrarlo se perderá la comunicación entre el CHECADOR y la "
            "base de datos central. Los registros y la sincronización no "
            "podrán comunicarse con BASE hasta que vuelva a abrirse.",
            QMessageBox.NoButton,
            self
        )
        boton_cerrar = confirmacion.addButton(
            "SÍ, CERRAR BASE", QMessageBox.AcceptRole
        )
        boton_seguir = confirmacion.addButton(
            "SEGUIR TRABAJANDO", QMessageBox.RejectRole
        )
        confirmacion.setDefaultButton(boton_seguir)
        confirmacion.exec()
        return confirmacion.clickedButton() == boton_cerrar

    def salir_del_sistema(self):
        """El botón y la X utilizan la misma confirmación de cierre."""
        if not self._confirmar_cierre_base():
            return
        app = QApplication.instance()
        if app is not None:
            for ventana in app.topLevelWidgets():
                if isinstance(ventana, QWidget):
                    ventana.setProperty("_cerrando_por_navegacion", True)
            app.quit()

    def aplicar_modo(self):
        oscuro = bool(getattr(self, "_modo_oscuro", obtener_modo_oscuro()))
        self.btn_modo.setText("☀  CAMBIAR A MODO CLARO" if oscuro else "☾  CAMBIAR A MODO OSCURO")
        central = self.centralWidget()
        central.setStyleSheet(self._estilo_base)
        if oscuro:
            central.setStyleSheet(self._estilo_base + """
                QWidget#inicioCentral { background-color:#081A15; }
                QFrame#tarjetaPrincipal { background-color:#172C23; border:1px solid #315844; }
                QLabel#bienvenidaInicio { color:#E7F8ED; }
                QLabel#indicacionInicio { color:#B5C9BD; }
                QLabel#pieInicio { color:#A9C5B4; }
            """)
        self.btn_modo.setStyleSheet(
            "QPushButton{background:#263F33;color:#E8FFF0;border:1px solid #547B62;border-radius:12px;padding:10px 15px;font-weight:800;}"
            "QPushButton:hover{background:#365B46;}"
            if oscuro else
            "QPushButton{background:#E8F4EC;color:#14532D;border:1px solid #B7D8C2;border-radius:12px;padding:10px 15px;font-weight:800;}"
            "QPushButton:hover{background:#D1E9D8;}"
        )

    def alternar_modo(self):
        self._modo_oscuro = not bool(getattr(self, "_modo_oscuro", obtener_modo_oscuro()))
        guardar_modo_oscuro(self._modo_oscuro)
        self.aplicar_modo()

    def verificar_conexion_checador(self):
        # La advertencia solo aparece en equipos configurados como checador.
        if not es_terminal_checador() or self._aviso_red_mostrado:
            return
        self._aviso_red_mostrado = True
        ruta_cfg = obtener_ruta_base() / "red_config.json"
        try:
            if enviar_heartbeat is None or not ruta_cfg.exists():
                raise ConnectionError("No existe la configuración de conexión.")
            enviar_heartbeat(ruta_cfg)
            sincronizar_cola_registros_offline()
            return
        except Exception:
            pass

        aviso = QMessageBox(self)
        aviso.setWindowTitle("Advertencia de conexión")
        aviso.setIcon(QMessageBox.Warning)
        aviso.setText("ESTE CHECADOR NO ESTÁ CONECTADO A LA RED")
        aviso.setInformativeText(
            "No se pudo establecer comunicación con el servidor de Frutería Andrade.\n\n"
            "Los registros que se hagan ahora quedarán pendientes de sincronización. "
            "Si este equipo tiene una copia local reciente de los empleados, podrá guardar "
            "el movimiento y una fotografía de respaldo. Si no existe esa copia, no será "
            "posible validar las cuentas hasta recuperar la conexión."
        )
        aviso.setStyleSheet("""
            QMessageBox { background:#FFF7ED; }
            QMessageBox QLabel { color:#7C2D12; font-size:14px; }
            QMessageBox QPushButton {
                background:#B45309; color:white; border:0; border-radius:7px;
                padding:9px 14px; min-width:130px; font-weight:bold;
            }
            QMessageBox QPushButton:hover { background:#92400E; }
        """)
        continuar = aviso.addButton("CONTINUAR SIN CONEXIÓN", QMessageBox.AcceptRole)
        cerrar = aviso.addButton("CERRAR APLICACIÓN", QMessageBox.RejectRole)
        aviso.exec()
        if aviso.clickedButton() is cerrar:
            QApplication.quit()

    def actualizar_reloj(self):
        ahora = datetime.now()
        self.reloj.setText(ahora.strftime("%H:%M:%S"))
        self.fecha.setText(ahora.strftime("%d/%m/%Y"))

    def abrir_iniciar_sesion(self):
        abrir_ventana_exclusiva(LoginWindow(), maximizar=False)

    def abrir_entradas_salidas(self):
        abrir_ventana_exclusiva(VentanaRegistroAsistencia(), maximizar=True)

    def abrir_reporte_falla(self):
        dialogo = VentanaReporteFalla(self)
        dialogo.exec()

    def abrir_precio_existencia(self):
        dialogo = VentanaPrecioExistencia("Consulta pública", self)
        dialogo.exec()

    def closeEvent(self, event):
        if self.property("_cerrando_por_navegacion"):
            event.accept()
            return
        if self._confirmar_cierre_base():
            self.setProperty("_cerrando_por_navegacion", True)
            app = QApplication.instance()
            if app is not None:
                for ventana in app.topLevelWidgets():
                    if isinstance(ventana, QWidget):
                        ventana.setProperty("_cerrando_por_navegacion", True)
                app.quit()
            event.accept()
        else:
            event.ignore()


# ==========================================
# REGISTRO DE ENTRADAS Y SALIDAS
# ==========================================

class VentanaRegistroAsistencia(QMainWindow):
    """Pantalla para registrar entradas y salidas mediante Cuenta Clave."""

    def __init__(self):
        super().__init__()
        self.tipo_seleccionado = "ENTRADA"

        self.setWindowTitle("Frutería Andrade | Registrar Entradas y Salidas")
        self.setMinimumSize(1050, 760)

        central = FondoConLogo()
        self.setCentralWidget(central)

        principal = QVBoxLayout(central)
        principal.setContentsMargins(0, 0, 0, 0)
        principal.setSpacing(0)

        encabezado = QFrame()
        encabezado.setFixedHeight(80)
        encabezado.setStyleSheet("background-color: #14243A;")

        header = QHBoxLayout(encabezado)
        header.setContentsMargins(28, 10, 28, 10)

        titulos = QVBoxLayout()
        titulo = QLabel("REGISTRO DE ENTRADAS Y SALIDAS")
        titulo.setStyleSheet("color: white; font-size: 21px; font-weight: bold;")
        subtitulo = QLabel("FRUTERÍA ANDRADE  |  CONTROL DE ASISTENCIA")
        subtitulo.setStyleSheet("color: #A9BCD3; font-size: 10px; letter-spacing: 2px;")
        titulos.addWidget(titulo)
        titulos.addWidget(subtitulo)

        self.reloj_header = QLabel()
        self.reloj_header.setStyleSheet(
            "color: white; background-color: #263B55; border-radius: 8px; "
            "padding: 10px 14px; font-size: 14px; font-weight: bold;"
        )

        btn_regresar = QPushButton("←  Pantalla principal")
        btn_regresar.setCursor(Qt.PointingHandCursor)
        btn_regresar.setStyleSheet("""
            QPushButton {
                background-color: #2563EB;
                color: white;
                border: none;
                border-radius: 8px;
                padding: 10px 16px;
                font-weight: bold;
            }
            QPushButton:hover {
                background-color: #1D4ED8;
            }
        """)
        btn_regresar.clicked.connect(self.regresar_inicio)

        header.addLayout(titulos)
        header.addStretch()
        header.addWidget(self.reloj_header)
        header.addWidget(btn_regresar)
        principal.addWidget(encabezado)

        contenido = QWidget()
        layout = QVBoxLayout(contenido)
        layout.setContentsMargins(32, 24, 32, 24)
        layout.setSpacing(16)

        panel = QFrame()
        panel.setStyleSheet("""
            QFrame {
                background-color: white;
                border: 1px solid #E2E8F0;
                border-radius: 16px;
            }
        """)
        panel_layout = QVBoxLayout(panel)
        panel_layout.setContentsMargins(24, 20, 24, 20)
        panel_layout.setSpacing(14)

        fila_tipo = QHBoxLayout()
        fila_tipo.setSpacing(14)

        self.btn_tipo_entrada = QPushButton("⬇  ENTRADA")
        self.btn_tipo_entrada.setCheckable(True)
        self.btn_tipo_entrada.setChecked(True)
        self.btn_tipo_entrada.setFixedHeight(50)
        self.btn_tipo_entrada.setCursor(Qt.PointingHandCursor)
        self.btn_tipo_entrada.clicked.connect(lambda: self.seleccionar_tipo("ENTRADA"))

        self.btn_tipo_salida = QPushButton("⬆  SALIDA")
        self.btn_tipo_salida.setCheckable(True)
        self.btn_tipo_salida.setFixedHeight(50)
        self.btn_tipo_salida.setCursor(Qt.PointingHandCursor)
        self.btn_tipo_salida.clicked.connect(lambda: self.seleccionar_tipo("SALIDA"))

        fila_tipo.addWidget(self.btn_tipo_entrada, 1)
        fila_tipo.addWidget(self.btn_tipo_salida, 1)
        panel_layout.addLayout(fila_tipo)

        fila_campos = QHBoxLayout()
        fila_campos.setSpacing(12)

        self.combo_empleados = QComboBox()
        self.combo_empleados.setMinimumHeight(44)
        self.combo_empleados.setStyleSheet("""
            QComboBox {
                background-color: #F8FAFC;
                color: #172B4D;
                border: 1px solid #CBD5E1;
                border-radius: 8px;
                padding: 8px 12px;
                font-size: 13px;
            }
            QComboBox QAbstractItemView {
                background-color: white;
                color: #172B4D;
                selection-background-color: #DBEAFE;
                selection-color: #172B4D;
            }
        """)
        self.cargar_combo_empleados()
        self.combo_empleados.currentIndexChanged.connect(self.al_cambiar_empleado)

        self.entrada_cuenta_clave = QLineEdit()
        self.entrada_cuenta_clave.setPlaceholderText("Ingresa tu cuenta clave...")
        self.entrada_cuenta_clave.setEchoMode(QLineEdit.Password)
        self.entrada_cuenta_clave.setMinimumHeight(44)
        self.entrada_cuenta_clave.setStyleSheet("""
            QLineEdit {
                background-color: #F8FAFC;
                color: #172B4D;
                border: 1px solid #CBD5E1;
                border-radius: 8px;
                padding: 8px 12px;
                font-size: 14px;
            }
            QLineEdit:focus {
                border: 1px solid #2563EB;
                background-color: white;
            }
        """)
        self.entrada_cuenta_clave.returnPressed.connect(self.guardar_registro)

        self.btn_registrar = QPushButton("REGISTRAR MOVIMIENTO")
        self.btn_registrar.setMinimumHeight(44)
        self.btn_registrar.setCursor(Qt.PointingHandCursor)
        self.btn_registrar.setStyleSheet("""
            QPushButton {
                background-color: #16A34A;
                color: white;
                border: none;
                border-radius: 8px;
                padding: 10px 20px;
                font-size: 13px;
                font-weight: bold;
            }
            QPushButton:hover {
                background-color: #15803D;
            }
        """)
        self.btn_registrar.clicked.connect(self.guardar_registro)

        fila_campos.addWidget(self.combo_empleados, 2)
        fila_campos.addWidget(self.entrada_cuenta_clave, 2)
        fila_campos.addWidget(self.btn_registrar, 1)
        panel_layout.addLayout(fila_campos)

        self.estado_registro = QLabel("Selecciona tu nombre e ingresa tu cuenta clave para registrar ENTRADA.")
        self.estado_registro.setStyleSheet("color: #16A34A; font-size: 13px; font-weight: bold;")
        panel_layout.addWidget(self.estado_registro)

        # Distribución en dos columnas: cámara cuadrada a la izquierda y registros a la derecha.
        zona = QHBoxLayout()
        zona.setSpacing(22)

        tarjeta_camara = QFrame()
        tarjeta_camara.setObjectName("tarjetaCamara")
        tarjeta_camara.setFixedWidth(420)
        tarjeta_camara.setStyleSheet("""
            QFrame#tarjetaCamara { background:#FFFFFF; border:1px solid #E2E8F0; border-radius:18px; }
        """)
        cam_layout = QVBoxLayout(tarjeta_camara)
        cam_layout.setContentsMargins(16, 18, 16, 16)
        cam_layout.setSpacing(12)
        titulo_camara = QLabel("RECONOCIMIENTO FACIAL")
        titulo_camara.setAlignment(Qt.AlignCenter)
        titulo_camara.setStyleSheet("color:#14243A;font-size:14px;font-weight:800;border:none;")
        cam_layout.addWidget(titulo_camara)

        self.vista_camara = QLabel("Conectando con la cámara USB…")
        self.vista_camara.setAlignment(Qt.AlignCenter)
        self.vista_camara.setFixedSize(380, 380)
        self.vista_camara.setStyleSheet("background:#0F172A;color:#E2E8F0;border:3px solid #CBD5E1;border-radius:14px;font-size:13px;")
        cam_layout.addWidget(self.vista_camara, 0, Qt.AlignHCenter)
        self.estado_camara = QLabel("Buscando la cámara USB…")
        self.estado_camara.setWordWrap(True)
        self.estado_camara.setAlignment(Qt.AlignCenter)
        self.estado_camara.setStyleSheet("color:#475569;font-size:12px;font-weight:600;border:none;")
        cam_layout.addWidget(self.estado_camara)
        self.btn_registro_manual = QPushButton("REGISTRO MANUAL · CUENTA CLAVE")
        self.btn_registro_manual.setMinimumHeight(40)
        self.btn_registro_manual.setEnabled(False)
        self.btn_registro_manual.setCursor(Qt.PointingHandCursor)
        self.btn_registro_manual.setStyleSheet("QPushButton{background:#E2E8F0;color:#334155;border:0;border-radius:9px;font-weight:700;padding:8px;} QPushButton:enabled{background:#2563EB;color:white;} QPushButton:enabled:hover{background:#1D4ED8;}")
        self.btn_registro_manual.clicked.connect(self.activar_registro_manual)
        cam_layout.addWidget(self.btn_registro_manual)

        self.btn_reporte_camara = QPushButton("⚠  GENERAR REPORTE DE FALLA")
        self.btn_reporte_camara.setMinimumHeight(42)
        self.btn_reporte_camara.setCursor(Qt.PointingHandCursor)
        self.btn_reporte_camara.setStyleSheet("""
            QPushButton { background:#D97706; color:white; border:0;
                border-radius:9px; font-weight:800; padding:9px; }
            QPushButton:hover { background:#B45309; }
        """)
        self.btn_reporte_camara.clicked.connect(self.abrir_reporte_desde_camara)
        cam_layout.addWidget(self.btn_reporte_camara)
        cam_layout.addStretch(1)

        columna_derecha = QVBoxLayout()
        columna_derecha.setSpacing(14)
        columna_derecha.addWidget(panel)
        titulo_tabla = QLabel("ÚLTIMOS MOVIMIENTOS REGISTRADOS")
        titulo_tabla.setStyleSheet("color:#172B4D;font-size:14px;font-weight:800;padding:2px 0;")
        columna_derecha.addWidget(titulo_tabla)

        self.tabla = QTableWidget(0, 5)
        self.tabla.setHorizontalHeaderLabels(["FECHA Y HORA", "EMPLEADO", "TURNO", "MOVIMIENTO", "CLASIFICACIÓN"])
        self.tabla.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.tabla.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.tabla.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.tabla.verticalHeader().setVisible(False)
        self.tabla.setAlternatingRowColors(True)
        self.tabla.setStyleSheet("""
            QTableWidget { background:white; alternate-background-color:#F8FAFC; color:#172B4D; border:1px solid #CBD5E1; border-radius:10px; gridline-color:#E2E8F0; }
            QHeaderView::section { background:#14243A; color:white; padding:10px 6px; border:none; font-weight:bold; }
        """)
        columna_derecha.addWidget(self.tabla, 1)
        zona.addWidget(tarjeta_camara, 0)
        zona.addLayout(columna_derecha, 1)
        layout.addLayout(zona, 1)
        principal.addWidget(contenido, 1)

        self.actualizar_estilos_tipo()
        self.cargar_ultimos_movimientos()

        self.timer = QTimer(self)
        self.timer.timeout.connect(self.actualizar_reloj)
        self.timer.start(1000)
        self.actualizar_reloj()

        self.cap = None
        self._ultimo_frame = None
        self._fallos_lectura_camara = 0
        self._backend_camara = None
        self.rostro_detectado_desde = None
        self.ultimo_escaneo = 0.0
        self.ultimo_registro = 0.0
        self.manual_ofrecido = False
        self.rostro_ya_registrado = False
        self._empleado_rechazado_id = None
        self._confirmacion_activa = False
        self._face_cascade = None
        self._ultimo_analisis_rostros = 0.0
        self._rostros_cache = []
        self._inicio_camara_intentado = False
        self.timer_camara = QTimer(self)
        self.timer_camara.timeout.connect(self.procesar_camara)

        self.timer_sync_offline = QTimer(self)
        self.timer_sync_offline.timeout.connect(self.sincronizar_pendientes)
        self.timer_sync_offline.start(15000)
        QTimer.singleShot(1800, self.sincronizar_pendientes)

    def sincronizar_pendientes(self):
        cantidad = sincronizar_cola_registros_offline()
        if cantidad:
            self.estado_registro.setStyleSheet(
                "color:#15803D;font-size:13px;font-weight:bold;"
            )
            self.estado_registro.setText(
                f"Se sincronizaron {cantidad} registro(s) que estaban pendientes por falta de red."
            )
            try:
                self.cargar_ultimos_movimientos()
            except Exception:
                pass

    def showEvent(self, event):
        """Enciende la cámara cada vez que esta pantalla vuelve a mostrarse."""
        super().showEvent(event)
        if self.cap is None or not self.cap.isOpened():
            self._inicio_camara_intentado = False
            QTimer.singleShot(250, self.iniciar_camara)

    def iniciar_camara(self):
        """Abre exclusivamente la cámara USB identificada por DirectShow."""
        if getattr(self, "_inicio_camara_intentado", False):
            if self.cap is not None and self.cap.isOpened():
                return
            return
        self._inicio_camara_intentado = True

        if cv2 is None:
            self.vista_camara.setText("OpenCV no está instalado.")
            self.estado_camara.setText(
                "Instala OpenCV con: python -m pip install opencv-python"
            )
            return

        captura = None
        try:
            self.estado_camara.setText("Identificando la cámara USB conectada…")

            # pygrabber enumera los nombres reales de DirectShow. Así evitamos
            # asumir que la cámara USB es el índice 0 (que suele ser la integrada).
            try:
                from pygrabber.dshow_graph import FilterGraph
            except ImportError as exc:
                raise RuntimeError(
                    "Falta el detector de cámaras. En PowerShell ejecuta: "
                    "python -m pip install pygrabber"
                ) from exc

            dispositivos = FilterGraph().get_input_devices()
            if not dispositivos:
                raise RuntimeError(
                    "Windows no reportó cámaras DirectShow. Desconecta y vuelve "
                    "a conectar la cámara USB."
                )

            nombres = [str(nombre) for nombre in dispositivos]
            nombres_norm = [nombre.casefold() for nombre in nombres]

            # Primero buscamos indicios explícitos de una cámara USB externa.
            # Prioridad explícita para la cámara externa confirmada.
            candidatos_dicota = [
                i for i, nombre in enumerate(nombres_norm)
                if "dicota" in nombre or "d31841" in nombre
            ]
            claves_usb = (
                "usb", "logitech", "c920", "c922", "brio", "lifecam",
                "streamcam", "razer", "elgato", "obsbot", "anker",
                "emeet", "a4tech", "rapoo"
            )
            candidatos_usb = candidatos_dicota or [
                i for i, nombre in enumerate(nombres_norm)
                if any(clave in nombre for clave in claves_usb)
            ]

            # Si el fabricante no incluye "USB" en el nombre, descartamos
            # nombres típicos de cámaras internas y elegimos la externa restante.
            if not candidatos_usb:
                internas = (
                    "integrated", "built-in", "builtin", "internal",
                    "truevision", "facetime", "ir camera"
                )
                candidatos_usb = [
                    i for i, nombre in enumerate(nombres_norm)
                    if not any(clave in nombre for clave in internas)
                ]

            if not candidatos_usb:
                listado = " | ".join(
                    f"{i}: {nombre}" for i, nombre in enumerate(nombres)
                )
                raise RuntimeError(
                    "No pude distinguir la cámara USB de la integrada. "
                    f"Cámaras detectadas: {listado}"
                )

            # Si hay más de una candidata externa, tomamos la última enumerada;
            # normalmente Windows lista primero la integrada y después la USB.
            indice_usb = obtener_indice_camara_configurado("asistencia", candidatos_usb[-1])
            if indice_usb < 0 or indice_usb >= len(nombres):
                indice_usb = candidatos_usb[-1]
            nombre_usb = nombres[indice_usb]

            self.estado_camara.setText(
                f"Abriendo cámara USB: {nombre_usb} (dispositivo {indice_usb})…"
            )

            # Intentamos DirectShow y, si ese backend falla, Media Foundation
            # sobre EL MISMO dispositivo USB; nunca abrimos la cámara integrada
            # ni recorremos índices al azar.
            errores = []
            backends = []
            if hasattr(cv2, "CAP_DSHOW"):
                backends.append(("DirectShow", cv2.CAP_DSHOW))
            if hasattr(cv2, "CAP_MSMF"):
                backends.append(("Media Foundation", cv2.CAP_MSMF))

            frame_prueba = None
            nombre_backend = None

            for nombre, backend in backends:
                prueba = None
                try:
                    prueba = cv2.VideoCapture(indice_usb, backend)
                    if prueba is None or not prueba.isOpened():
                        errores.append(f"{nombre}: no abrió el dispositivo")
                        continue

                    # MJPG reduce el ancho de banda USB y puede evitar
                    # imágenes partidas o franjas en cámaras UVC.
                    try:
                        prueba.set(
                            cv2.CAP_PROP_FOURCC,
                            cv2.VideoWriter_fourcc(*"MJPG")
                        )
                    except Exception:
                        pass
                    prueba.set(cv2.CAP_PROP_FRAME_WIDTH, 640)
                    prueba.set(cv2.CAP_PROP_FRAME_HEIGHT, 480)
                    prueba.set(cv2.CAP_PROP_FPS, 30)
                    if hasattr(cv2, "CAP_PROP_BUFFERSIZE"):
                        prueba.set(cv2.CAP_PROP_BUFFERSIZE, 1)

                    for _ in range(24):
                        ok, frame = prueba.read()
                        if ok and frame is not None and getattr(frame, "size", 0):
                            frame_prueba = frame
                            break
                        __import__("time").sleep(0.10)

                    if frame_prueba is not None:
                        captura = prueba
                        prueba = None
                        nombre_backend = nombre
                        break
                    errores.append(f"{nombre}: abrió, pero no entregó video")
                except Exception as exc:
                    errores.append(f"{nombre}: {exc}")
                finally:
                    if prueba is not None:
                        try:
                            prueba.release()
                        except Exception:
                            pass

            if captura is None or frame_prueba is None:
                raise RuntimeError(
                    f"Se detectó '{nombre_usb}', pero no se pudo recibir video. "
                    + " / ".join(errores)
                )

            self.cap = captura
            captura = None
            self._fallos_lectura_camara = 0
            self._backend_camara = nombre_backend

            # CascadeClassifier no está disponible en algunas instalaciones
            # incompletas/alteradas de cv2. No debemos bloquear el video por eso:
            # si falta, procesar_camara usa face_recognition (dlib) como detector.
            self._face_cascade = None
            try:
                if (hasattr(cv2, "CascadeClassifier") and hasattr(cv2, "data")
                        and hasattr(cv2.data, "haarcascades")):
                    cascade = cv2.data.haarcascades + "haarcascade_frontalface_default.xml"
                    clasificador = cv2.CascadeClassifier(cascade)
                    if not clasificador.empty():
                        self._face_cascade = clasificador
            except Exception:
                self._face_cascade = None
            self.estado_camara.setText(
                f"Cámara USB conectada: {nombre_usb} · {nombre_backend}."
            )
            self.vista_camara.setText("")
            self._ultimo_analisis_rostros = 0.0
            self._rostros_cache = []
            self.timer_camara.start(33)

        except Exception as exc:
            self.cap = None
            self.vista_camara.setPixmap(QPixmap())
            self.vista_camara.setText("No se pudo mostrar el video USB.")
            self.estado_camara.setText(str(exc))
        finally:
            if captura is not None:
                try:
                    captura.release()
                except Exception:
                    pass

    def procesar_camara(self):
        if self.cap is None:
            return
        ok, frame = self.cap.read()
        if not ok or frame is None:
            self._fallos_lectura_camara = getattr(self, "_fallos_lectura_camara", 0) + 1
            if self._fallos_lectura_camara >= 20:
                self.timer_camara.stop()
                self.estado_camara.setText(
                    "La cámara dejó de enviar imagen. Cierra otras aplicaciones que puedan usarla "
                    "y vuelve a entrar a esta pantalla."
                )
                self.vista_camara.setText("Se perdió la señal de video.")
            return
        self._fallos_lectura_camara = 0
        frame = cv2.flip(frame, 1)
        self._ultimo_frame = frame.copy()
        ahora = __import__("time").monotonic()
        # Refrescar el video con mayor frecuencia y analizar rostros
        # solo cada 0.45 segundos para evitar bloquear la interfaz.
        if ahora - getattr(self, "_ultimo_analisis_rostros", 0.0) >= 0.45:
            self._ultimo_analisis_rostros = ahora
            rostros_nuevos = []
            if self._face_cascade is not None:
                gris = cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY)
                rostros_nuevos = self._face_cascade.detectMultiScale(
                    gris, scaleFactor=1.15, minNeighbors=5, minSize=(70, 70)
                )
            elif face_recognition is not None:
                alto_original, ancho_original = frame.shape[:2]
                reducido = cv2.resize(
                    frame,
                    (max(1, ancho_original // 2), max(1, alto_original // 2)),
                    interpolation=cv2.INTER_AREA
                )
                rgb_reducido = cv2.cvtColor(reducido, cv2.COLOR_BGR2RGB)
                ubicaciones = face_recognition.face_locations(
                    rgb_reducido, model="hog"
                )
                rostros_nuevos = [
                    (izquierda * 2, arriba * 2,
                     (derecha - izquierda) * 2, (abajo - arriba) * 2)
                    for arriba, derecha, abajo, izquierda in ubicaciones
                ]
            self._rostros_cache = list(rostros_nuevos)

        rostros = getattr(self, "_rostros_cache", [])
        ahora = __import__("time").monotonic()

        for (x, y, w, h) in rostros:
            cv2.rectangle(frame, (x, y), (x+w, y+h), (40, 200, 80), 2)

        if len(rostros) == 0:
            self.rostro_detectado_desde = None
            self.manual_ofrecido = False
            self.rostro_ya_registrado = False
            self._empleado_rechazado_id = None
            self.btn_registro_manual.setEnabled(False)
            self.estado_camara.setText("Sin rostro detectado. En espera; no se consulta la base de datos.")
        else:
            if self.rostro_detectado_desde is None:
                self.rostro_detectado_desde = ahora
                self.ultimo_escaneo = 0
                self.manual_ofrecido = False
            transcurrido = ahora - self.rostro_detectado_desde
            if (not self.rostro_ya_registrado
                    and ahora - self.ultimo_escaneo >= 3
                    and ahora - self.ultimo_registro >= 5):
                self.ultimo_escaneo = ahora
                self.buscar_rostro(frame)
            if transcurrido >= 12 and not self.manual_ofrecido:
                self.manual_ofrecido = True
                self.btn_registro_manual.setEnabled(True)
                self.estado_camara.setText(
                    "No se identificó una cara registrada en 12 segundos. Puedes usar el registro manual."
                )

        rgb = cv2.cvtColor(frame, cv2.COLOR_BGR2RGB)
        alto, ancho, canales = rgb.shape
        imagen = QImage(rgb.data, ancho, alto, canales*ancho, QImage.Format_RGB888).copy()
        pixmap = QPixmap.fromImage(imagen).scaled(
            self.vista_camara.size(), Qt.KeepAspectRatioByExpanding, Qt.SmoothTransformation
        )
        x = max(0, (pixmap.width() - self.vista_camara.width()) // 2)
        y = max(0, (pixmap.height() - self.vista_camara.height()) // 2)
        self.vista_camara.setPixmap(pixmap.copy(x, y, self.vista_camara.width(), self.vista_camara.height()))

    def buscar_rostro(self, frame):
        """Identifica el rostro detectado y programa una confirmación visible."""
        if face_recognition is None:
            self.estado_camara.setText(
                "Rostro detectado, pero falta face_recognition para identificarlo."
            )
            return
        if self._confirmacion_activa or self.rostro_ya_registrado:
            return

        try:
            rgb = cv2.cvtColor(frame, cv2.COLOR_BGR2RGB)
            cajas = getattr(self, "_rostros_cache", [])
            ubicaciones = []
            for caja in cajas:
                x, y, w, h = [int(v) for v in caja[:4]]
                # face_recognition espera (arriba, derecha, abajo, izquierda).
                ubicaciones.append((max(0, y), min(rgb.shape[1], x + w),
                                    min(rgb.shape[0], y + h), max(0, x)))

            # Reutilizar la caja que ya detectó la cámara evita una segunda
            # búsqueda completa y mejora la probabilidad de obtener el descriptor.
            encontrados = face_recognition.face_encodings(
                rgb, known_face_locations=ubicaciones or None, num_jitters=1
            )
            if not encontrados:
                self.estado_camara.setText(
                    "Rostro detectado en cámara; acércate un poco y mira de frente para identificarte."
                )
                return

            try:
                with conectar_bd() as c:
                    empleados = c.execute(
                        """SELECT id,nombre,turno,codigo_qr,face_encoding FROM empleados
                           WHERE estado='Activo' AND face_encoding IS NOT NULL
                           AND TRIM(face_encoding) <> ''"""
                    ).fetchall()
            except ConnectionError:
                empleados = [
                    e for e in cargar_cache_empleados()
                    if e.get("estado", "Activo") == "Activo" and e.get("face_encoding")
                ]

            if not empleados:
                self.estado_camara.setText(
                    "Rostro detectado, pero ningún empleado activo tiene fotografía facial registrada."
                )
                return

            mejor, distancia_minima = None, 1.0
            for emp in empleados:
                try:
                    descriptor = json.loads(emp["face_encoding"])
                    distancia = float(
                        face_recognition.face_distance([descriptor], encontrados[0])[0]
                    )
                    if distancia < distancia_minima:
                        mejor, distancia_minima = emp, distancia
                except Exception:
                    continue

            if mejor is None or distancia_minima > 0.48:
                self.estado_camara.setText(
                    "Rostro detectado, pero no coincide con una persona registrada."
                )
                return

            if self._empleado_rechazado_id == mejor["id"]:
                self.estado_camara.setText(
                    f"Identidad de {mejor['nombre']} rechazada. No se guardó ningún movimiento."
                )
                return

            self._confirmacion_activa = True
            tipo = self.tipo_seleccionado
            self.estado_camara.setText(
                f"Coincidencia encontrada: {mejor['nombre']}. Esperando confirmación…"
            )
            # Evita abrir un QMessageBox dentro del callback del temporizador de video.
            QTimer.singleShot(
                0,
                lambda empleado=dict(mejor), movimiento=tipo:
                    self.mostrar_confirmacion_rostro(empleado, movimiento)
            )
        except Exception as exc:
            self._confirmacion_activa = False
            self.estado_camara.setText(f"Error durante reconocimiento: {exc}")

    def mostrar_confirmacion_rostro(self, empleado, tipo):
        """Muestra la confirmación y solo guarda asistencia cuando se acepta."""
        try:
            respuesta = QMessageBox.question(
                self,
                "Confirmar identidad",
                f"¿Eres {empleado['nombre']}?\n\n"
                f"Turno: {empleado['turno']}\n"
                f"Movimiento a registrar: {tipo}\n\n"
                "Si confirmas, se guardará el movimiento con la fecha y hora actuales.",
                QMessageBox.Yes | QMessageBox.No,
                QMessageBox.No
            )

            if respuesta == QMessageBox.Yes:
                try:
                    registrado = registrar_evento_cuenta_clave(
                        empleado["codigo_qr"], tipo,
                        origen="RECONOCIMIENTO_FACIAL_CONFIRMADO",
                        empleado_id=empleado["id"]
                    )
                    pendiente_offline = False
                except ConnectionError:
                    guardar_registro_pendiente_local(
                        empleado, tipo, "RECONOCIMIENTO_FACIAL_OFFLINE",
                        getattr(self, "_ultimo_frame", None)
                    )
                    registrado = True
                    pendiente_offline = True
                if registrado:
                    self.ultimo_registro = __import__("time").monotonic()
                    self.rostro_ya_registrado = True
                    if pendiente_offline:
                        mensaje = (
                            f"{tipo} capturada para {empleado['nombre']}. "
                            "Quedó pendiente de sincronizar; se guardó una foto de respaldo si la cámara estaba activa."
                        )
                    else:
                        mensaje = f"{tipo} confirmada y registrada para {empleado['nombre']}."
                    self.estado_camara.setText(mensaje)
                    self.estado_registro.setStyleSheet(
                        "color: #16A34A; font-size: 13px; font-weight: bold;"
                    )
                    self.estado_registro.setText(mensaje)
                    self.cargar_ultimos_movimientos()
                    self.manual_ofrecido = False
                    self.btn_registro_manual.setEnabled(False)
                else:
                    self.estado_camara.setText(
                        "No se pudo guardar el movimiento. Verifica si ya existe un registro duplicado."
                    )
            else:
                self._empleado_rechazado_id = empleado["id"]
                self.estado_camara.setText(
                    "Identidad rechazada. No se guardó ningún movimiento."
                )
        except Exception as exc:
            self.estado_camara.setText(f"No se pudo completar la confirmación: {exc}")
        finally:
            self._confirmacion_activa = False

    def abrir_reporte_desde_camara(self):
        registrar_actividad("Registro de asistencia", "Abrió Generar reporte de falla desde la cámara")
        dialogo = VentanaReporteFalla(self)
        dialogo.exec()

    def activar_registro_manual(self):
        self.entrada_cuenta_clave.setEchoMode(QLineEdit.Normal)
        self.entrada_cuenta_clave.setFocus()
        self.estado_registro.setText("Registro manual habilitado. Ingresa tu cuenta clave.")

    def detener_camara(self):
        if hasattr(self, "timer_camara") and self.timer_camara.isActive():
            self.timer_camara.stop()
        if getattr(self, "cap", None) is not None:
            try:
                self.cap.release()
            except Exception:
                pass
            self.cap = None
        # Permite un nuevo intento cuando el usuario vuelva a entrar a la pantalla.
        self._inicio_camara_intentado = False
        if hasattr(self, "vista_camara"):
            self.vista_camara.setPixmap(QPixmap())
            self.vista_camara.setText("Conectando con la cámara USB…")

    def regresar_inicio(self):
        abrir_ventana_exclusiva(PantallaInicio(), maximizar=False)

    def actualizar_reloj(self):
        self.reloj_header.setText(datetime.now().strftime("%d/%m/%Y  %H:%M:%S"))

    def seleccionar_tipo(self, tipo):
        self.tipo_seleccionado = tipo
        self.actualizar_estilos_tipo()
        self.estado_registro.setStyleSheet("color: #16A34A; font-size: 13px; font-weight: bold;")
        self.estado_registro.setText(f"Ingresa tu cuenta clave para registrar {tipo}.")
        self.entrada_cuenta_clave.setFocus()

    def actualizar_estilos_tipo(self):
        es_entrada = self.tipo_seleccionado == "ENTRADA"
        self.btn_tipo_entrada.setChecked(es_entrada)
        self.btn_tipo_salida.setChecked(not es_entrada)

        self.btn_tipo_entrada.setStyleSheet(
            "QPushButton { background-color: #16A34A; color: white; border: 2px solid #15803D; "
            "border-radius: 10px; font-size: 15px; font-weight: bold; }"
            if es_entrada else
            "QPushButton { background-color: #F1F5F9; color: #334155; border: 1px solid #CBD5E1; "
            "border-radius: 10px; font-size: 15px; font-weight: bold; }"
        )
        self.btn_tipo_salida.setStyleSheet(
            "QPushButton { background-color: #D97706; color: white; border: 2px solid #B45309; "
            "border-radius: 10px; font-size: 15px; font-weight: bold; }"
            if not es_entrada else
            "QPushButton { background-color: #F1F5F9; color: #334155; border: 1px solid #CBD5E1; "
            "border-radius: 10px; font-size: 15px; font-weight: bold; }"
        )

    def cargar_combo_empleados(self):
        self.combo_empleados.clear()
        self.combo_empleados.addItem("— Selecciona tu nombre —", None)
        for emp in obtener_empleados():
            self.combo_empleados.addItem(f"{emp['nombre']} ({emp['turno']})", emp["id"])

    def al_cambiar_empleado(self):
        self.entrada_cuenta_clave.clear()
        self.entrada_cuenta_clave.setFocus()

    def guardar_registro(self):
        empleado_id_seleccionado = self.combo_empleados.currentData()
        cuenta_clave = self.entrada_cuenta_clave.text().strip()

        if not cuenta_clave:
            self.estado_registro.setStyleSheet("color: #DC2626; font-size: 13px; font-weight: bold;")
            self.estado_registro.setText("Debes ingresar tu cuenta clave para registrar el movimiento.")
            QMessageBox.warning(
                self, "Cuenta clave requerida",
                "No se puede registrar el movimiento sin ingresar tu cuenta clave."
            )
            self.entrada_cuenta_clave.setFocus()
            return

        try:
            empleado = obtener_empleado_por_clave(cuenta_clave)
        except ConnectionError:
            self.estado_registro.setStyleSheet("color:#B91C1C;font-size:13px;font-weight:bold;")
            self.estado_registro.setText(
                "Sin conexión y sin copia local disponible. No se puede validar esta cuenta clave."
            )
            QMessageBox.warning(
                self, "No se puede validar el registro",
                "El checador no tiene conexión con el servidor ni una copia local de empleados. "
                "Conecta la red y vuelve a intentarlo."
            )
            return
        if empleado is None:
            self.estado_registro.setStyleSheet("color: #DC2626; font-size: 13px; font-weight: bold;")
            self.estado_registro.setText("La cuenta clave ingresada no es válida o el empleado está inactivo.")
            QMessageBox.warning(
                self, "Cuenta clave incorrecta",
                "La cuenta clave ingresada no corresponde a ningún empleado activo."
            )
            self.entrada_cuenta_clave.clear()
            self.entrada_cuenta_clave.setFocus()
            return

        if empleado_id_seleccionado is not None and empleado["id"] != empleado_id_seleccionado:
            self.estado_registro.setStyleSheet("color: #DC2626; font-size: 13px; font-weight: bold;")
            self.estado_registro.setText("La cuenta clave no corresponde al empleado seleccionado.")
            QMessageBox.warning(
                self, "Datos no coinciden",
                "La cuenta clave ingresada no pertenece al empleado seleccionado."
            )
            self.entrada_cuenta_clave.clear()
            self.entrada_cuenta_clave.setFocus()
            return

        try:
            registrado = registrar_evento_cuenta_clave(
                cuenta_clave,
                self.tipo_seleccionado,
                origen="PANTALLA_INICIO",
                empleado_id=empleado["id"]
            )
            pendiente_offline = False
        except ConnectionError:
            guardar_registro_pendiente_local(
                empleado, self.tipo_seleccionado, "PANTALLA_INICIO_OFFLINE",
                getattr(self, "_ultimo_frame", None)
            )
            registrado = True
            pendiente_offline = True
        if registrado:
            ahora = datetime.now()
            hora = ahora.strftime("%H:%M:%S")
            color_c, estado_c = clasificar_asistencia(
                empleado["turno"], self.tipo_seleccionado, ahora.strftime("%Y-%m-%d %H:%M:%S")
            )
            self.estado_registro.setStyleSheet("color: #16A34A; font-size: 13px; font-weight: bold;")
            if pendiente_offline:
                self.estado_registro.setStyleSheet(
                    "color:#B45309;font-size:13px;font-weight:bold;"
                )
                self.estado_registro.setText(
                    f"{self.tipo_seleccionado} capturada para {empleado['nombre']} a las {hora}. "
                    "Pendiente de sincronizar; se guardó respaldo fotográfico si la cámara estaba activa."
                )
            else:
                self.estado_registro.setText(
                    f"{self.tipo_seleccionado} registrada para {empleado['nombre']} ({empleado['turno']}) a las {hora} — {estado_c}."
                )
            self.entrada_cuenta_clave.clear()
            self.combo_empleados.setCurrentIndex(0)
            self.cargar_ultimos_movimientos()
            if pendiente_offline:
                QMessageBox.warning(
                    self, "Registro pendiente de sincronizar",
                    f"Se guardó localmente el movimiento de {empleado['nombre']} a las {hora}.\n\n"
                    "El servidor no estaba disponible. El programa intentará enviarlo automáticamente "
                    "cuando regrese la conexión. Se guardó una fotografía de respaldo si había imagen de cámara."
                )
            else:
                QMessageBox.information(
                    self, "Registro guardado",
                    f"{self.tipo_seleccionado} registrada correctamente:\n\n"
                    f"Empleado: {empleado['nombre']}\n"
                    f"Turno: {empleado['turno']}\n"
                    f"Clasificación: {estado_c} ({color_c})\n"
                    f"Hora: {hora}"
                )

    def cargar_ultimos_movimientos(self):
        filas = obtener_ultimas_asistencias(15)
        self.tabla.setRowCount(len(filas))
        for r, fila in enumerate(filas):
            color_c, estado_c = clasificar_asistencia(fila["turno"], fila["tipo"], fila["fecha_hora"])
            ajuste = obtener_ajuste_asistencia_dia(fila["empleado_id"], fila["fecha_hora"])
            if ajuste:
                estado_c = str(ajuste["estado"]) + " (CORREGIDO)"
                color_c = "ROJO" if ajuste["estado"] == "FALTA" else ("AMARILLO" if ajuste["estado"] == "RETARDO" else "VERDE")
            valores = [
                fila["fecha_hora"],
                fila["nombre"],
                fila["turno"],
                fila["tipo"],
                estado_c,
            ]
            for c, val in enumerate(valores):
                item = QTableWidgetItem(str(val))
                item.setTextAlignment(Qt.AlignCenter)
                if color_c != "NEUTRAL":
                    item.setBackground(qcolor_asistencia(color_c))
                    item.setForeground(qtexto_asistencia(color_c))
                self.tabla.setItem(r, c, item)

    def closeEvent(self, event):
        if hasattr(self, "timer_camara"):
            self.timer_camara.stop()
        if hasattr(self, "timer_sync_offline"):
            self.timer_sync_offline.stop()
        self.detener_camara()
        if not self.property("_cerrando_por_navegacion"):
            abrir_ventana_exclusiva(PantallaInicio(), maximizar=False)
        event.accept()


# ==========================================
# VENTANA DE UNA CAMARA INDIVIDUAL
# ==========================================

def ruta_config_dvr():
    return obtener_ruta_base() / "configuracion_dvr.json"


_CONFIG_DVR_CACHE = None


def cargar_config_dvr(forzar=False):
    """Lee primero la configuración general del servidor y conserva una copia local de respaldo."""
    global _CONFIG_DVR_CACHE
    if _CONFIG_DVR_CACHE is not None and not forzar:
        return json.loads(json.dumps(_CONFIG_DVR_CACHE, ensure_ascii=False))
    archivo = ruta_config_dvr()
    ruta_red = obtener_ruta_base() / "red_config.json"
    if obtener_configuracion_compartida is not None and ruta_red.exists():
        try:
            datos = obtener_configuracion_compartida(ruta_red)
            if isinstance(datos, dict) and ("dvr" in datos or "canales" in datos):
                temporal = archivo.with_suffix(".tmp")
                temporal.write_text(json.dumps(datos, ensure_ascii=False, indent=2), encoding="utf-8")
                os.replace(temporal, archivo)
                _CONFIG_DVR_CACHE = datos
                return json.loads(json.dumps(datos, ensure_ascii=False))
        except Exception:
            pass
    if archivo.exists():
        try:
            with open(archivo, "r", encoding="utf-8") as f:
                datos = json.load(f)
            if isinstance(datos, dict):
                _CONFIG_DVR_CACHE = datos
                return json.loads(json.dumps(datos, ensure_ascii=False))
        except Exception:
            pass
    _CONFIG_DVR_CACHE = {"dvr": {}, "canales": {}, "preferencias_usuarios": {}}
    return json.loads(json.dumps(_CONFIG_DVR_CACHE, ensure_ascii=False))


def guardar_config_dvr(datos):
    """Guarda el DVR en el servidor central; la copia local es solo respaldo."""
    ruta_red = obtener_ruta_base() / "red_config.json"
    if guardar_configuracion_compartida is None or not ruta_red.exists():
        raise RuntimeError("No está disponible el servidor central para compartir la configuración del DVR.")
    guardar_configuracion_compartida(ruta_red, datos)
    global _CONFIG_DVR_CACHE
    _CONFIG_DVR_CACHE = json.loads(json.dumps(datos, ensure_ascii=False))
    archivo = ruta_config_dvr()
    temporal = archivo.with_suffix(".tmp")
    temporal.write_text(json.dumps(datos, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(temporal, archivo)


def ruta_preferencias_vista_camaras():
    return obtener_carpeta_datos() / "preferencias_vista_camaras.json"


def cargar_preferencia_vista_camaras(usuario):
    ruta_red = obtener_ruta_base() / "red_config.json"
    if obtener_preferencia_camaras is not None and ruta_red.exists():
        try:
            cantidad = int(obtener_preferencia_camaras(ruta_red, usuario))
            if cantidad in (4, 9, 16, 32):
                return cantidad
        except Exception:
            pass
    try:
        datos = json.loads(ruta_preferencias_vista_camaras().read_text(encoding="utf-8"))
        cantidad = int(datos.get(usuario, 4))
        return cantidad if cantidad in (4, 9, 16, 32) else 4
    except Exception:
        return 4


def guardar_preferencia_vista_camaras(usuario, cantidad):
    cantidad = int(cantidad)
    if cantidad not in (4, 9, 16, 32):
        return
    ruta_red = obtener_ruta_base() / "red_config.json"
    guardado_servidor = False
    if guardar_preferencia_camaras is not None and ruta_red.exists():
        try:
            guardar_preferencia_camaras(ruta_red, usuario, cantidad)
            guardado_servidor = True
        except Exception:
            pass
    # Copia local de respaldo; la preferencia central se usa cuando hay conexión.
    ruta = ruta_preferencias_vista_camaras()
    try:
        datos = json.loads(ruta.read_text(encoding="utf-8")) if ruta.exists() else {}
    except Exception:
        datos = {}
    datos[str(usuario)] = cantidad
    carpeta = obtener_carpeta_datos()
    _aplicar_proteccion_so(carpeta, bloquear=False)
    try:
        temporal = ruta.with_suffix(".tmp")
        temporal.write_text(json.dumps(datos, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(temporal, ruta)
    finally:
        asegurar_candado_carpeta()
    return guardado_servidor


def construir_url_rtsp(dvr, canal):
    marca = dvr.get("marca", "Dahua")
    ip = dvr.get("ip", "").strip()
    puerto = int(dvr.get("puerto_rtsp", 554))
    usuario = urllib.parse.quote(str(dvr.get("usuario", "")), safe="")
    clave = urllib.parse.quote(str(dvr.get("clave", "")), safe="")
    credenciales = f"{usuario}:{clave}@" if usuario or clave else ""
    if marca == "Hikvision":
        # Canal 1 principal = 101; subflujo = 102.
        sufijo = "01" if dvr.get("flujo", "Principal") == "Principal" else "02"
        return f"rtsp://{credenciales}{ip}:{puerto}/Streaming/Channels/{canal}{sufijo}"
    subtipo = "0" if dvr.get("flujo", "Principal") == "Principal" else "1"
    return f"rtsp://{credenciales}{ip}:{puerto}/cam/realmonitor?channel={canal}&subtype={subtipo}"


class VentanaConfigurarDVR(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Configurar DVR y cámaras")
        self.setMinimumSize(760, 620)
        self.datos = cargar_config_dvr()
        dvr = self.datos.get("dvr", {})

        # Colores explícitos para evitar controles blancos con texto blanco.
        self.setStyleSheet("""
            QDialog { background: #F1F5F9; }
            QLabel { color: #172B4D; }
            QLineEdit, QComboBox {
                color: #172B4D;
                background-color: #FFFFFF;
                selection-background-color: #176B45;
                selection-color: #FFFFFF;
                padding: 7px;
                border: 1px solid #94A3B8;
                border-radius: 6px;
                min-height: 22px;
            }
            QComboBox::drop-down {
                background-color: #E2E8F0;
                border-left: 1px solid #94A3B8;
                width: 26px;
            }
            QComboBox QAbstractItemView {
                color: #172B4D;
                background-color: #FFFFFF;
                selection-background-color: #176B45;
                selection-color: #FFFFFF;
                border: 1px solid #94A3B8;
            }
            QTableWidget {
                color: #172B4D;
                background-color: #FFFFFF;
                gridline-color: #CBD5E1;
            }
            QHeaderView::section {
                color: #FFFFFF;
                background-color: #243B53;
                padding: 7px;
                border: 0;
                font-weight: bold;
            }
            QCheckBox { color: #172B4D; }
            QPushButton {
                color: #172B4D;
                background-color: #E2E8F0;
                border: 1px solid #94A3B8;
                border-radius: 7px;
                padding: 9px 13px;
                font-weight: bold;
            }
            QPushButton:hover { background-color: #CBD5E1; }
            QPushButton:disabled { color: #64748B; background-color: #E2E8F0; }
        """)

        raiz = QVBoxLayout(self)
        titulo = QLabel("CONFIGURACIÓN DE DVR Y CÁMARAS")
        titulo.setStyleSheet("font-size:20px;font-weight:800;color:#14243A;")
        raiz.addWidget(titulo)

        formulario = QFormLayout()
        self.ip = QLineEdit(dvr.get("ip", ""))
        self.ip.setPlaceholderText("Ejemplo: 192.168.1.23")
        self.marca = QComboBox()
        self.marca.addItems(["Dahua", "Hikvision"])
        self.marca.setCurrentText(dvr.get("marca", "Dahua"))
        self.usuario = QLineEdit(dvr.get("usuario", ""))

        formulario.addRow("Dirección IP del DVR:", self.ip)
        formulario.addRow("Marca:", self.marca)
        formulario.addRow("Usuario del DVR (si aplica):", self.usuario)
        raiz.addLayout(formulario)

        fila_ping = QHBoxLayout()
        self.btn_ping = QPushButton("PROBAR CONEXIÓN (PING)")
        self.btn_ping.setStyleSheet("""
            QPushButton {
                background-color: #176B45;
                color: #FFFFFF;
                border: none;
                border-radius: 7px;
                padding: 10px 14px;
                font-weight: bold;
            }
            QPushButton:hover { background-color: #21865A; }
            QPushButton:pressed { background-color: #105437; }
            QPushButton:disabled { background-color: #94A3B8; color: #FFFFFF; }
        """)
        self.estado_ping = QLabel("Introduce la IP del DVR y verifica la conexión.")
        self.estado_ping.setWordWrap(True)
        self.estado_ping.setStyleSheet("color:#334155;")
        self.btn_ping.clicked.connect(self.probar_ping)
        fila_ping.addWidget(self.btn_ping)
        fila_ping.addWidget(self.estado_ping, 1)
        raiz.addLayout(fila_ping)

        raiz.addWidget(QLabel("CANALES: activa los que quieras mostrar, asígnales nombre y resolución."))
        self.tabla = QTableWidget(32, 4)
        self.tabla.setHorizontalHeaderLabels(["Usar", "Canal DVR", "Nombre", "Resolución"])
        self.tabla.verticalHeader().setVisible(False)
        self.tabla.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)
        self.tabla.setMinimumHeight(290)
        self.tabla.setStyleSheet("""
            QTableWidget { color:#172B4D; background:#FFFFFF; }
            QTableWidget QLineEdit {
                color:#172B4D; background:#FFFFFF;
                border:1px solid #CBD5E1; padding:5px;
            }
            QTableWidget QComboBox {
                color:#172B4D; background:#FFFFFF;
                border:1px solid #CBD5E1; padding:5px;
            }
        """)

        canales = self.datos.get("canales", {})
        for n in range(1, 33):
            cfg = canales.get(str(n), {})
            chk = QCheckBox()
            chk.setChecked(bool(cfg.get("activo", False)))
            nombre = QLineEdit(cfg.get("nombre", f"Cámara {n}"))
            nombre.setStyleSheet("color:#172B4D;background:#FFFFFF;padding:5px;border:1px solid #CBD5E1;")
            resol = QComboBox()
            resol.addItems(["Según DVR", "1920x1080", "1280x720", "704x576", "640x360"])
            resol.setCurrentText(cfg.get("resolucion", "Según DVR"))
            resol.setStyleSheet("""
                QComboBox { color:#172B4D; background:#FFFFFF; padding:5px; }
                QComboBox QAbstractItemView { color:#172B4D; background:#FFFFFF; selection-background-color:#176B45; }
            """)
            self.tabla.setCellWidget(n-1, 0, chk)
            self.tabla.setItem(n-1, 1, QTableWidgetItem(str(n)))
            self.tabla.setCellWidget(n-1, 2, nombre)
            self.tabla.setCellWidget(n-1, 3, resol)

        raiz.addWidget(self.tabla, 1)
        botones = QHBoxLayout()
        guardar = QPushButton("GUARDAR CONFIGURACIÓN")
        guardar.setStyleSheet("background:#176B45;color:white;padding:10px;font-weight:bold;border-radius:7px;")
        cancelar = QPushButton("CERRAR")
        guardar.clicked.connect(self.guardar)
        cancelar.clicked.connect(self.reject)
        botones.addStretch()
        botones.addWidget(guardar)
        botones.addWidget(cancelar)
        raiz.addLayout(botones)

        aviso = QLabel(
            "El puerto RTSP estándar (554) y el flujo principal se utilizan automáticamente. "
            "La contraseña no se solicita ni se guarda en esta ventana."
        )
        aviso.setWordWrap(True)
        aviso.setStyleSheet("color:#475569;font-size:11px;")
        raiz.addWidget(aviso)

    def probar_ping(self):
        ip = self.ip.text().strip()
        import ipaddress
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            QMessageBox.warning(self, "IP no válida", "Escribe una dirección IP válida, por ejemplo 192.168.1.23.")
            return
        self.btn_ping.setEnabled(False)
        self.estado_ping.setText("Comprobando conexión...")
        self.estado_ping.setStyleSheet("color:#334155;")
        QApplication.processEvents()
        try:
            r = subprocess.run(
                ["ping", "-n", "1", "-w", "1800", ip],
                capture_output=True, text=True, timeout=4, creationflags=_SUBPROCESS_CREATIONFLAGS
            )
            if r.returncode == 0:
                self.estado_ping.setText(f"✓ El equipo {ip} respondió al ping.")
                self.estado_ping.setStyleSheet("color:#15803D;font-weight:bold;")
            else:
                self.estado_ping.setText(
                    f"✕ No hubo respuesta de {ip}. Revisa red/IP; algunos equipos bloquean ping."
                )
                self.estado_ping.setStyleSheet("color:#B91C1C;font-weight:bold;")
        except Exception as e:
            self.estado_ping.setText(f"No se pudo probar: {e}")
            self.estado_ping.setStyleSheet("color:#B91C1C;")
        finally:
            self.btn_ping.setEnabled(True)

    def guardar(self):
        ip = self.ip.text().strip()
        import ipaddress
        try:
            ipaddress.ip_address(ip)
        except Exception:
            QMessageBox.warning(self, "IP no válida", "Escribe una dirección IP válida, por ejemplo 192.168.1.23.")
            return

        # Se conservan valores internos estándar; ya no se muestran como opciones.
        self.datos["dvr"] = {
            "ip": ip,
            "marca": self.marca.currentText(),
            "puerto_rtsp": 554,
            "usuario": self.usuario.text().strip(),
            "clave": "",
            "flujo": "Principal"
        }
        canales = {}
        for n in range(1, 33):
            canales[str(n)] = {
                "activo": self.tabla.cellWidget(n-1, 0).isChecked(),
                "nombre": self.tabla.cellWidget(n-1, 2).text().strip() or f"Cámara {n}",
                "resolucion": self.tabla.cellWidget(n-1, 3).currentText()
            }
        self.datos["canales"] = canales
        try:
            guardar_config_dvr(self.datos)
        except Exception as e:
            QMessageBox.critical(self, "Error", f"No se pudo guardar la configuración: {e}")
            return
        QMessageBox.information(self, "Configuración guardada", "Se guardó el DVR y la selección de canales.")
        self.accept()


class VentanaCamaraIndividual(QDialog):
    def __init__(self, numero, parent=None):
        super().__init__(parent)
        self.numero = numero
        self.captura = None
        datos = cargar_config_dvr()
        dvr = datos.get("dvr", {})
        cfg = datos.get("canales", {}).get(str(numero), {})
        nombre = cfg.get("nombre", f"Cámara {numero}")
        self.setWindowTitle(nombre)
        self.setMinimumSize(700, 480)
        self.setStyleSheet("QDialog{background:#0B1420;}")
        layout = QVBoxLayout(self)
        titulo = QLabel(f"{nombre}  ·  CANAL {numero}")
        titulo.setAlignment(Qt.AlignCenter); titulo.setStyleSheet("color:white;font-size:22px;font-weight:bold;")
        self.pantalla = QLabel("Preparando conexión de video...")
        self.pantalla.setAlignment(Qt.AlignCenter); self.pantalla.setMinimumSize(640, 360)
        self.pantalla.setStyleSheet("background:#111E2D;color:#CBD5E1;border:2px solid #334155;border-radius:12px;")
        self.estado = QLabel(""); self.estado.setStyleSheet("color:#94A3B8;")
        cerrar = QPushButton("CERRAR VISTA"); cerrar.clicked.connect(self.close)
        layout.addWidget(titulo); layout.addWidget(self.pantalla, 1); layout.addWidget(self.estado); layout.addWidget(cerrar)
        if not cfg.get("activo", False):
            self.pantalla.setText("Este canal no está activado. Entra a Configurar DVR y actívalo.")
        elif not dvr.get("ip"):
            self.pantalla.setText("Primero configura la dirección IP del DVR.")
        elif cv2 is None:
            self.pantalla.setText("OpenCV no está disponible en este programa.")
        else:
            self._abrir_stream(dvr, cfg)
        self.timer = QTimer(self); self.timer.timeout.connect(self._leer_frame)
        if self.captura is not None: self.timer.start(40)

    def _abrir_stream(self, dvr, cfg):
        try:
            url = construir_url_rtsp(dvr, self.numero)
            self.captura = cv2.VideoCapture(url, cv2.CAP_FFMPEG)
            self.captura.set(cv2.CAP_PROP_BUFFERSIZE, 1)
            if not self.captura.isOpened():
                self.captura.release(); self.captura = None
                self.pantalla.setText("No se pudo abrir el video. Verifica IP, usuario, contraseña, puerto RTSP y canal.")
            else:
                self.estado.setText("Conectado al flujo RTSP del DVR.")
        except Exception as e:
            self.pantalla.setText(f"Error al conectar: {e}")

    def _leer_frame(self):
        if self.captura is None: return
        ok, frame = self.captura.read()
        if not ok: return
        resolucion = cargar_config_dvr().get("canales", {}).get(str(self.numero), {}).get("resolucion", "Según DVR")
        if resolucion != "Según DVR":
            try:
                w, h = [int(x) for x in resolucion.split("x")]
                frame = cv2.resize(frame, (w, h))
            except Exception: pass
        frame = cv2.cvtColor(frame, cv2.COLOR_BGR2RGB)
        h, w, ch = frame.shape
        imagen = QImage(frame.data, w, h, ch*w, QImage.Format_RGB888).copy()
        pix = QPixmap.fromImage(imagen).scaled(self.pantalla.size(), Qt.KeepAspectRatio, Qt.SmoothTransformation)
        self.pantalla.setPixmap(pix)

    def closeEvent(self, event):
        if hasattr(self, "timer"): self.timer.stop()
        if self.captura is not None:
            self.captura.release(); self.captura = None
        event.accept()


# ==========================================
# MONITOR CCTV DE 32 CANALES
# ==========================================

class DialogoSeleccionCamaras(QDialog):
    """Permite que cada usuario elija los canales que desea visualizar."""
    def __init__(self, seleccionadas, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Elegir cámaras visibles")
        self.setMinimumSize(420, 520)
        self.setStyleSheet("QDialog{background:#F1F5F9;} QLabel{color:#172B4D;} QCheckBox{color:#172B4D;padding:5px;} QPushButton{padding:9px 14px;border-radius:7px;font-weight:bold;background:#176B45;color:white;}")
        layout = QVBoxLayout(self)
        titulo = QLabel("SELECCIONA LAS CÁMARAS QUE DESEAS VER")
        titulo.setStyleSheet("font-size:15px;font-weight:800;color:#14243A;")
        layout.addWidget(titulo)
        ayuda = QLabel("Tu selección se guardará para tu usuario y se conservará al volver a entrar.")
        ayuda.setWordWrap(True)
        layout.addWidget(ayuda)
        fila = QHBoxLayout()
        todos = QPushButton("Seleccionar todas")
        ninguno = QPushButton("Desmarcar todas")
        fila.addWidget(todos); fila.addWidget(ninguno)
        layout.addLayout(fila)
        scroll = QScrollArea(); scroll.setWidgetResizable(True)
        contenido = QWidget(); columna = QVBoxLayout(contenido)
        self.checks = {}
        seleccionadas = set(int(x) for x in seleccionadas)
        for n in range(1, 33):
            cb = QCheckBox(f"Cámara {n:02d}")
            cb.setChecked(n in seleccionadas)
            self.checks[n] = cb
            columna.addWidget(cb)
        columna.addStretch(1)
        scroll.setWidget(contenido); layout.addWidget(scroll, 1)
        todos.clicked.connect(lambda: [c.setChecked(True) for c in self.checks.values()])
        ninguno.clicked.connect(lambda: [c.setChecked(False) for c in self.checks.values()])
        botones = QDialogButtonBox(QDialogButtonBox.Save | QDialogButtonBox.Cancel)
        botones.accepted.connect(self.accept); botones.rejected.connect(self.reject)
        layout.addWidget(botones)

    def obtener_seleccion(self):
        return [n for n, cb in self.checks.items() if cb.isChecked()]


def ruta_seleccion_camaras():
    return obtener_carpeta_datos() / "seleccion_camaras_usuarios.json"


def cargar_seleccion_camaras(usuario):
    ruta = ruta_seleccion_camaras()
    try:
        datos = json.loads(ruta.read_text(encoding="utf-8"))
        valores = datos.get(str(usuario))
        if isinstance(valores, list):
            validos = sorted({int(x) for x in valores if 1 <= int(x) <= 32})
            return validos or list(range(1, 33))
    except Exception:
        pass
    return list(range(1, 33))


def guardar_seleccion_camaras(usuario, seleccion):
    ruta = ruta_seleccion_camaras()
    try:
        datos = json.loads(ruta.read_text(encoding="utf-8")) if ruta.exists() else {}
    except Exception:
        datos = {}
    datos[str(usuario)] = sorted({int(x) for x in seleccion if 1 <= int(x) <= 32})
    carpeta = obtener_carpeta_datos(); _aplicar_proteccion_so(carpeta, bloquear=False)
    try:
        temporal = ruta.with_suffix(".tmp")
        temporal.write_text(json.dumps(datos, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(temporal, ruta)
    finally:
        asegurar_candado_carpeta()


class VentanaCamaras(QMainWindow):

    def __init__(self, usuario="Mantenimiento", sesion_id=None):
        super().__init__()

        self.usuario = usuario
        self.sesion_id = sesion_id
        self.maximizado = False
        cargar_config_dvr(forzar=True)

        self.setWindowTitle("FRUTERÍA ANDRADE - CCTV")
        self.setMinimumSize(860, 580)

        self.setStyleSheet("""
            QMainWindow {
                background-color: #0B1420;
            }
        """)

        central = QWidget()
        self.setCentralWidget(central)

        principal = QVBoxLayout(central)
        principal.setContentsMargins(0, 0, 0, 0)
        principal.setSpacing(0)

        encabezado = QFrame()
        encabezado.setFixedHeight(75)
        encabezado.setStyleSheet("""
            background-color: #14243A;
        """)

        header = QHBoxLayout(encabezado)
        header.setContentsMargins(22, 10, 22, 10)

        titulo = QLabel("◉  FRUTERÍA ANDRADE")
        titulo.setStyleSheet("""
            color: white;
            font-size: 21px;
            font-weight: bold;
        """)

        subtitulo = QLabel("SISTEMA DE VIDEOVIGILANCIA")
        subtitulo.setStyleSheet("""
            color: #94A3B8;
            font-size: 10px;
            letter-spacing: 2px;
        """)

        titulo_layout = QVBoxLayout()
        titulo_layout.addWidget(titulo)
        titulo_layout.addWidget(subtitulo)

        estado = QLabel("●  SISTEMA CCTV")
        estado.setStyleSheet("""
            color: #FBBF24;
            background-color: #453817;
            padding: 10px;
            border-radius: 8px;
            font-weight: bold;
            font-size: 11px;
        """)

        boton_pantalla = QPushButton("⛶  Pantalla completa")
        boton_pantalla.setCursor(Qt.PointingHandCursor)
        boton_pantalla.setStyleSheet("""
            QPushButton {
                background-color: #263B55;
                color: white;
                border: none;
                border-radius: 8px;
                padding: 10px;
            }

            QPushButton:hover {
                background-color: #365675;
            }
        """)
        boton_pantalla.clicked.connect(self.alternar_pantalla)

        boton_regresar = QPushButton("←  Regresar")
        boton_regresar.setCursor(Qt.PointingHandCursor)
        boton_regresar.setStyleSheet("""
            QPushButton {
                background-color: #2563EB;
                color: white;
                border: none;
                border-radius: 8px;
                padding: 10px 15px;
                font-weight: bold;
            }

            QPushButton:hover {
                background-color: #1D4ED8;
            }
        """)
        boton_regresar.clicked.connect(self.regresar)

        header.addLayout(titulo_layout)
        header.addStretch()
        header.addWidget(estado)
        header.addWidget(boton_pantalla)
        header.addWidget(boton_regresar)

        principal.addWidget(encabezado)

        herramientas = QFrame()
        herramientas.setStyleSheet("""
            background-color: #172638;
        """)

        herramientas_layout = QHBoxLayout(herramientas)
        herramientas_layout.setContentsMargins(22, 12, 22, 12)

        etiqueta = QLabel("DISTRIBUCIÓN DE CÁMARAS")
        etiqueta.setStyleSheet("""
            color: #CBD5E1;
            font-size: 12px;
            font-weight: bold;
        """)

        self.selector = QComboBox()
        self.selector.addItems([
            "4 cámaras",
            "9 cámaras",
            "16 cámaras",
            "32 cámaras"
        ])

        self.selector.setFixedWidth(150)
        self.selector.setStyleSheet("""
            QComboBox {
                background-color: #263B55;
                color: white;
                border: 1px solid #475569;
                border-radius: 7px;
                padding: 8px;
            }

            QComboBox QAbstractItemView {
                background-color: #263B55;
                color: white;
                selection-background-color: #2563EB;
            }
        """)

        cantidad_preferida = cargar_preferencia_vista_camaras(self.usuario)
        indice_preferido = {4: 0, 9: 1, 16: 2, 32: 3}.get(cantidad_preferida, 0)
        self.selector.setCurrentIndex(indice_preferido)
        self.selector.currentIndexChanged.connect(self.actualizar_camaras)

        self.btn_elegir_camaras = QPushButton("☷  ELEGIR CÁMARAS")
        self.btn_elegir_camaras.setCursor(Qt.PointingHandCursor)
        self.btn_elegir_camaras.setStyleSheet("QPushButton{background:#2563EB;color:white;border:0;border-radius:7px;padding:9px 13px;font-weight:bold;} QPushButton:hover{background:#1D4ED8;}")
        self.btn_elegir_camaras.clicked.connect(self.configurar_camaras_visibles)

        self.btn_configurar_dvr = QPushButton("⚙  CONFIGURAR DVR")
        self.btn_configurar_dvr.setCursor(Qt.PointingHandCursor)
        self.btn_configurar_dvr.setStyleSheet("QPushButton{background:#176B45;color:white;border:0;border-radius:7px;padding:9px 13px;font-weight:bold;} QPushButton:hover{background:#21865A;}")
        self.btn_configurar_dvr.clicked.connect(self.abrir_configuracion_dvr)
        self.btn_configurar_dvr.setVisible(str(self.usuario).strip().lower() == "mantenimiento")
        herramientas_layout.addWidget(etiqueta)
        herramientas_layout.addStretch()
        herramientas_layout.addWidget(self.selector)
        herramientas_layout.addWidget(self.btn_elegir_camaras)
        herramientas_layout.addWidget(self.btn_configurar_dvr)

        principal.addWidget(herramientas)

        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setStyleSheet("""
            QScrollArea {
                background-color: #0B1420;
                border: none;
            }

            QScrollBar:vertical {
                background: #172638;
                width: 10px;
            }

            QScrollBar::handle:vertical {
                background: #475569;
                border-radius: 5px;
            }
        """)

        self.contenedor = QWidget()
        self.contenedor.setStyleSheet("""
            background-color: #0B1420;
        """)

        self.grid = QGridLayout(self.contenedor)
        self.grid.setContentsMargins(18, 18, 18, 18)
        self.grid.setSpacing(12)

        self.scroll.setWidget(self.contenedor)

        principal.addWidget(self.scroll, 1)

        pie = QLabel(
            "32 CANALES DISPONIBLES  |  FRUTERÍA ANDRADE CCTV"
        )

        pie.setAlignment(Qt.AlignCenter)
        pie.setFixedHeight(35)
        pie.setStyleSheet("""
            color: #64748B;
            background-color: #14243A;
            font-size: 10px;
        """)

        principal.addWidget(pie)

        self.actualizar_camaras()

    def crear_camara(self, numero):

        boton = QPushButton()

        boton.setMinimumSize(130, 105)
        boton.setCursor(Qt.PointingHandCursor)

        datos_cctv = cargar_config_dvr()
        cfg_canal = datos_cctv.get("canales", {}).get(str(numero), {})
        nombre_canal = cfg_canal.get("nombre", f"Cámara {numero}")
        estado_canal = "● LISTA PARA CONECTAR" if cfg_canal.get("activo") and datos_cctv.get("dvr", {}).get("ip") else "● SIN CONFIGURAR"
        boton.setText(f"◉\n{nombre_canal}\nCANAL {numero:02d}\n{estado_canal}")

        boton.setStyleSheet("""
            QPushButton {
                background-color: #172638;
                color: #CBD5E1;
                border: 1px solid #334155;
                border-radius: 10px;
                font-size: 12px;
                font-weight: bold;
                padding: 8px;
            }

            QPushButton:hover {
                background-color: #203B55;
                border: 2px solid #38BDF8;
                color: white;
            }

            QPushButton:pressed {
                background-color: #2563EB;
            }
        """)

        boton.clicked.connect(
            lambda checked=False, n=numero:
            self.abrir_camara(n)
        )

        return boton

    def actualizar_camaras(self):

        while self.grid.count():

            elemento = self.grid.takeAt(0)

            widget = elemento.widget()

            if widget:
                widget.deleteLater()

        cantidades = [4, 9, 16, 32]
        columnas = [2, 3, 4, 4]

        indice = self.selector.currentIndex()

        cantidad = cantidades[indice]
        num_columnas = columnas[indice]

        tamanos = {
            4: (300, 220),
            9: (220, 165),
            16: (175, 130),
            32: (140, 105)
        }
        ancho_min, alto_min = tamanos[cantidad]
        seleccionadas = cargar_seleccion_camaras(self.usuario)
        visibles = seleccionadas[:cantidad]
        for indice, numero in enumerate(visibles):
            fila = indice // num_columnas
            columna = indice % num_columnas
            boton = self.crear_camara(numero)
            boton.setMinimumSize(ancho_min, alto_min)
            self.grid.addWidget(boton, fila, columna)

        if not visibles:
            aviso = QLabel("No has seleccionado cámaras. Pulsa ELEGIR CÁMARAS para configurarlas.")
            aviso.setStyleSheet("color:#F8FAFC;font-size:14px;padding:20px;")
            aviso.setAlignment(Qt.AlignCenter)
            self.grid.addWidget(aviso, 0, 0, 1, num_columnas)

        for columna in range(num_columnas):
            self.grid.setColumnStretch(columna, 1)
        guardar_preferencia_vista_camaras(self.usuario, cantidad)

    def configurar_camaras_visibles(self):
        dialogo = DialogoSeleccionCamaras(cargar_seleccion_camaras(self.usuario), self)
        if dialogo.exec():
            seleccion = dialogo.obtener_seleccion()
            if not seleccion:
                QMessageBox.warning(self, "Selección vacía", "Selecciona al menos una cámara para continuar.")
                return
            guardar_seleccion_camaras(self.usuario, seleccion)
            self.actualizar_camaras()

    def abrir_configuracion_dvr(self):
        dlg = VentanaConfigurarDVR(self)
        if dlg.exec():
            self.actualizar_camaras()

    def abrir_camara(self, numero):

        ventana = VentanaCamaraIndividual(numero, self)
        ventana.showMaximized()
        ventana.exec()

    def alternar_pantalla(self):

        if self.maximizado:

            self.showNormal()
            self.maximizado = False

        else:

            self.showFullScreen()
            self.maximizado = True

    def regresar(self):
        if self.usuario == "Mantenimiento":
            abrir_ventana_exclusiva(VentanaMantenimiento(self.sesion_id), maximizar=True)
        else:
            abrir_ventana_exclusiva(VentanaPrincipal(self.usuario, self.sesion_id), maximizar=True)

    def closeEvent(self, event):
        if not self.property("_cerrando_por_navegacion"):
            self.regresar()
        event.accept()


# ==========================================
# DETALLE DE UNA PERSONA
# ==========================================

class VentanaPersona(QDialog):

    def __init__(self, empleado_id, parent=None):
        super().__init__(parent)
        # Fijar desde el inicio el ID del empleado cuyo expediente está abierto.
        # Todas las correcciones se guardan exclusivamente para este ID.
        self.empleado_id = int(empleado_id)
        empleado_id = self.empleado_id

        self.setWindowTitle("Expediente del empleado")
        self.setMinimumSize(800, 560)
        ajustar_a_pantalla(self, 0.85, 0.85, 800, 560)
        self.setWindowFlags(
            self.windowFlags()
            | Qt.WindowMaximizeButtonHint
            | Qt.WindowMinimizeButtonHint
        )

        empleado = obtener_empleado(empleado_id)
        if empleado is None:
            QMessageBox.warning(self, "Registro no encontrado",
                                "No fue posible encontrar a esta persona.")
            self.close()
            return

        self.setStyleSheet("""
            QDialog {
                background-color: #F1F5F9;
            }
            QLabel#titulo {
                color: #172B4D;
                font-size: 25px;
                font-weight: bold;
            }
            QLabel#subtitulo {
                color: #64748B;
                font-size: 13px;
            }
            QFrame#panel {
                background-color: white;
                border: 1px solid #E2E8F0;
                border-radius: 13px;
            }
            QLineEdit {
                background-color: #FFFFFF;
                color: #172B4D;
                border: 1px solid #94A3B8;
                border-radius: 7px;
                padding: 8px 10px;
                selection-background-color: #2563EB;
                selection-color: #FFFFFF;
            }
            QLineEdit:focus { border: 2px solid #2563EB; }
            QComboBox {
                background-color: #FFFFFF;
                color: #172B4D;
                border: 1px solid #94A3B8;
                border-radius: 7px;
                padding: 8px 30px 8px 10px;
                min-height: 20px;
            }
            QComboBox:hover { border-color: #2563EB; }
            QComboBox:focus { border: 2px solid #2563EB; }
            QComboBox::drop-down {
                subcontrol-origin: padding;
                subcontrol-position: top right;
                width: 26px;
                border-left: 1px solid #CBD5E1;
            }
            QComboBox QAbstractItemView {
                background-color: #FFFFFF;
                color: #172B4D;
                selection-background-color: #DBEAFE;
                selection-color: #172B4D;
                border: 1px solid #94A3B8;
                outline: 0;
            }
        """)

        contenedor = QVBoxLayout(self)
        contenedor.setContentsMargins(0, 0, 0, 0)
        fondo = FondoConLogo()
        contenedor.addWidget(fondo)

        principal = QVBoxLayout(fondo)
        principal.setContentsMargins(25, 22, 25, 22)
        principal.setSpacing(14)

        titulo = QLabel(empleado["nombre"])
        titulo.setObjectName("titulo")

        subtitulo = QLabel("EXPEDIENTE DEL EMPLEADO")
        subtitulo.setObjectName("subtitulo")

        principal.addWidget(titulo)
        principal.addWidget(subtitulo)

        panel = QFrame()
        panel.setObjectName("panel")
        datos = QGridLayout(panel)
        datos.setContentsMargins(20, 18, 20, 18)
        datos.setHorizontalSpacing(35)
        datos.setVerticalSpacing(14)

        campos = [
            ("Cuenta clave", empleado["cuenta_clave"]),
            ("Puesto", empleado["puesto"]),
            ("Turno", empleado["turno"]),
            ("Estado", empleado["estado"]),
            ("Fecha de registro", empleado["fecha_registro"]),
        ]

        for indice, (etiqueta, valor) in enumerate(campos):
            fila = indice // 2
            columna = (indice % 2) * 2

            nombre_campo = QLabel(etiqueta.upper())
            nombre_campo.setStyleSheet(
                "color: #64748B; font-size: 10px; font-weight: bold;"
            )

            valor_campo = QLabel(str(valor))
            valor_campo.setStyleSheet(
                "color: #172B4D; font-size: 15px; font-weight: bold;"
            )

            datos.addWidget(nombre_campo, fila * 2, columna)
            datos.addWidget(valor_campo, fila * 2 + 1, columna)

        principal.addWidget(panel)

        titulo_historial = QLabel("HISTORIAL DE ENTRADAS Y SALIDAS")
        titulo_historial.setStyleSheet("""
            color: #172B4D;
            font-size: 15px;
            font-weight: bold;
            margin-top: 5px;
        """)
        principal.addWidget(titulo_historial)

        self.tabla = QTableWidget()
        self.tabla.setColumnCount(4)
        self.tabla.setHorizontalHeaderLabels([
            "FECHA Y HORA", "MOVIMIENTO", "CLASIFICACIÓN", "ORIGEN"
        ])
        self.tabla.horizontalHeader().setSectionResizeMode(
            QHeaderView.Stretch
        )
        self.tabla.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.tabla.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.tabla.setSelectionMode(QAbstractItemView.SingleSelection)
        self.tabla.verticalHeader().setVisible(False)
        self.tabla.setAlternatingRowColors(True)
        self.tabla.setStyleSheet("""
            QTableWidget {
                background-color: white;
                alternate-background-color: #F8FAFC;
                color: #334155;
                border: 1px solid #E2E8F0;
                border-radius: 9px;
                gridline-color: #E2E8F0;
                selection-background-color: #DBEAFE;
                selection-color: #172B4D;
            }
            QHeaderView::section {
                background-color: #14243A;
                color: white;
                padding: 11px;
                border: none;
                font-size: 11px;
                font-weight: bold;
            }
        """)

        asistencias = obtener_asistencias(empleado_id)
        self.tabla.setRowCount(len(asistencias))

        for fila, registro in enumerate(asistencias):
            color_c, estado_c = clasificar_asistencia(
                empleado["turno"], registro["tipo"], registro["fecha_hora"]
            )
            ajuste = obtener_ajuste_asistencia_dia(empleado_id, registro["fecha_hora"])
            if ajuste:
                estado_c = str(ajuste["estado"]) + " (CORREGIDO)"
                color_c = "ROJO" if ajuste["estado"] == "FALTA" else ("AMARILLO" if ajuste["estado"] == "RETARDO" else "VERDE")
            valores = [
                registro["fecha_hora"],
                registro["tipo"],
                estado_c,
                registro["origen"] or "—"
            ]
            for columna, valor in enumerate(valores):
                item = QTableWidgetItem(str(valor))
                item.setTextAlignment(Qt.AlignCenter)
                if color_c != "NEUTRAL":
                    item.setBackground(qcolor_asistencia(color_c))
                    item.setForeground(qtexto_asistencia(color_c))
                self.tabla.setItem(fila, columna, item)

        principal.addWidget(self.tabla, 1)

        if not asistencias:
            aviso = QLabel(
                "Todavía no hay entradas o salidas registradas para esta persona."
            )
            aviso.setAlignment(Qt.AlignCenter)
            aviso.setStyleSheet("color: #64748B; font-size: 12px;")
            principal.addWidget(aviso)

        # Corrección de estado diario disponible para cualquier usuario que abra el expediente.
        titulo_correccion = QLabel("MODIFICAR ASISTENCIA, FALTA O RETARDO")
        titulo_correccion.setStyleSheet("color:#172B4D;font-size:14px;font-weight:800;margin-top:8px;")
        principal.addWidget(titulo_correccion)
        fila_correccion = QHBoxLayout()
        self.fecha_correccion = QLineEdit(datetime.now().strftime("%Y-%m-%d"))
        self.fecha_correccion.setPlaceholderText("AAAA-MM-DD")
        self.fecha_correccion.setMaximumWidth(145)
        self.fecha_correccion.setMinimumHeight(38)
        self.fecha_correccion.setObjectName("fechaCorreccionIndividual")
        self.fecha_correccion.setStyleSheet("background-color: #FFFFFF; color: #172B4D; selection-background-color: #2563EB; selection-color: #FFFFFF; border: 2px solid #64748B; border-radius: 7px; padding: 8px 10px;")
        pal_fecha = self.fecha_correccion.palette()
        pal_fecha.setColor(QPalette.Base, QColor("#FFFFFF"))
        pal_fecha.setColor(QPalette.Text, QColor("#172B4D"))
        pal_fecha.setColor(QPalette.Highlight, QColor("#2563EB"))
        pal_fecha.setColor(QPalette.HighlightedText, QColor("#FFFFFF"))
        self.fecha_correccion.setPalette(pal_fecha)
        self.estado_correccion = QComboBox()
        self.estado_correccion.addItems(["ASISTENCIA", "FALTA", "RETARDO"])
        self.estado_correccion.setMinimumHeight(38)
        self.estado_correccion.setMinimumWidth(145)
        self.estado_correccion.setObjectName("estadoCorreccionIndividual")
        self.estado_correccion.setStyleSheet("QComboBox { background-color: #FFFFFF; color: #172B4D; } QComboBox QLineEdit { background-color: #FFFFFF; color: #172B4D; } QComboBox::drop-down { background-color: #E2E8F0; width: 28px; border-left: 1px solid #64748B; } QComboBox QAbstractItemView { background-color: #FFFFFF; color: #172B4D; selection-background-color: #DBEAFE; selection-color: #172B4D; border: 1px solid #64748B; outline: 0; } QComboBox QAbstractItemView::item { color: #172B4D; background-color: #FFFFFF; min-height: 28px; padding: 4px; }")
        pal_estado = self.estado_correccion.palette()
        pal_estado.setColor(QPalette.Base, QColor("#FFFFFF"))
        pal_estado.setColor(QPalette.Button, QColor("#FFFFFF"))
        pal_estado.setColor(QPalette.Text, QColor("#172B4D"))
        pal_estado.setColor(QPalette.ButtonText, QColor("#172B4D"))
        pal_estado.setColor(QPalette.Highlight, QColor("#DBEAFE"))
        pal_estado.setColor(QPalette.HighlightedText, QColor("#172B4D"))
        self.estado_correccion.setPalette(pal_estado)
        self.estado_correccion.setView(QListView())
        self.estado_correccion.view().setStyleSheet("background-color: #FFFFFF; color: #172B4D; selection-background-color: #DBEAFE; selection-color: #172B4D;")
        self.motivo_correccion = QLineEdit()
        self.motivo_correccion.setPlaceholderText("Motivo de la corrección (opcional)")
        self.motivo_correccion.setMinimumHeight(38)
        self.motivo_correccion.setStyleSheet("QLineEdit { background-color:#FFFFFF; color:#172B4D; border:1px solid #64748B; border-radius:7px; padding:8px 10px; selection-background-color:#2563EB; selection-color:#FFFFFF; } QLineEdit:focus { border:2px solid #2563EB; }")
        btn_guardar_correccion = QPushButton("GUARDAR ESTADO")
        btn_guardar_correccion.setCursor(Qt.PointingHandCursor)
        btn_guardar_correccion.setStyleSheet("QPushButton{background:#0F766E;color:white;border:0;border-radius:7px;padding:9px 14px;font-weight:bold;} QPushButton:hover{background:#115E59;}")
        btn_guardar_correccion.clicked.connect(lambda: self.guardar_correccion_expediente(empleado_id))
        self.lbl_fecha_correccion = QLabel("Fecha:")
        self.lbl_estado_correccion = QLabel("Estado:")
        self.btn_guardar_correccion = btn_guardar_correccion
        fila_correccion.addWidget(self.lbl_fecha_correccion)
        fila_correccion.addWidget(self.fecha_correccion)
        fila_correccion.addWidget(self.lbl_estado_correccion)
        fila_correccion.addWidget(self.estado_correccion)
        fila_correccion.addWidget(self.motivo_correccion, 1)
        fila_correccion.addWidget(self.btn_guardar_correccion)
        principal.addLayout(fila_correccion)
        self.nota_correccion = QLabel("Solo los usuarios autorizados por Mantenimiento pueden corregir estados. Los cambios conservan intactas las entradas y salidas originales y quedan registrados en la bitácora.")
        nota_correccion = self.nota_correccion
        nota_correccion.setWordWrap(True)
        nota_correccion.setStyleSheet("color:#64748B;font-size:11px;")
        principal.addWidget(nota_correccion)

        boton_cerrar = QPushButton("CERRAR EXPEDIENTE")
        boton_cerrar.setFixedHeight(42)
        boton_cerrar.setCursor(Qt.PointingHandCursor)
        boton_cerrar.setStyleSheet("""
            QPushButton {
                background-color: #2563EB;
                color: white;
                border: none;
                border-radius: 8px;
                font-weight: bold;
            }
            QPushButton:hover {
                background-color: #1D4ED8;
            }
        """)
        boton_cerrar.clicked.connect(self.close)
        principal.addWidget(boton_cerrar)

    def aplicar_permisos_correccion(self):
        """Oculta los controles a quien no tenga autorización expresa de Mantenimiento."""
        usuario = str(getattr(self, "usuario_actual", "") or "")
        autorizado = (usuario == "Mantenimiento" or
                      obtener_permisos_usuario(usuario).get("acceso_editar_asistencias", False))
        for widget in (self.lbl_fecha_correccion, self.fecha_correccion,
                       self.lbl_estado_correccion, self.estado_correccion,
                       self.motivo_correccion, self.btn_guardar_correccion,
                       self.nota_correccion):
            widget.setVisible(bool(autorizado))
        return bool(autorizado)

    def guardar_correccion_expediente(self, empleado_id):
        usuario = str(getattr(self, "usuario_actual", "") or "")
        if not (usuario == "Mantenimiento" or
                obtener_permisos_usuario(usuario).get("acceso_editar_asistencias", False)):
            QMessageBox.warning(self, "Acceso restringido",
                                "Mantenimiento no te ha autorizado a modificar asistencias.")
            return
        fecha = self.fecha_correccion.text().strip()
        estado = self.estado_correccion.currentText()
        motivo = self.motivo_correccion.text().strip()
        # El nombre de usuario activo se obtiene de la sesión que abrió el expediente,
        # cuando la ventana fue creada desde el módulo de base de datos.
        usuario = getattr(self, "usuario_actual", "Usuario")
        empleado_id = self.empleado_id
        try:
            fecha_cambio = guardar_ajuste_asistencia(empleado_id, fecha, estado, motivo, usuario)
        except Exception as exc:
            QMessageBox.warning(self, "No se pudo guardar", str(exc))
            return
        empleado_actual = obtener_empleado(empleado_id)
        nombre_actual = empleado_actual["nombre"] if empleado_actual else f"ID {empleado_id}"
        QMessageBox.information(self, "Corrección guardada", f"Estado actualizado únicamente para {nombre_actual}, el {fecha}: {estado}.\nNo se modificaron las asistencias de otros empleados.\nCambio registrado: {fecha_cambio}")
        # Actualiza la clasificación de los movimientos del día seleccionado.
        for fila in range(self.tabla.rowCount()):
            fecha_hora = self.tabla.item(fila, 0).text() if self.tabla.item(fila, 0) else ""
            if fecha_hora[:10] == fecha:
                item = self.tabla.item(fila, 2)
                if item:
                    item.setText(estado + " (CORREGIDO)")
                    color = "ROJO" if estado == "FALTA" else ("AMARILLO" if estado == "RETARDO" else "VERDE")
                    item.setBackground(qcolor_asistencia(color))
                    item.setForeground(qtexto_asistencia(color))


# ==========================================
# MODULO BASE DE DATOS (CON BOTONES REPORTES Y ALARMAS)
# ==========================================

class VentanaCorreccionAsistencias(QDialog):
    """Permite a usuarios autorizados corregir el estado diario sin tocar movimientos originales."""
    def __init__(self, usuario, parent=None):
        super().__init__(parent)
        self.usuario = usuario
        self.setWindowTitle("Corregir asistencias históricas")
        self.resize(980, 650)
        self.setStyleSheet("""
            QDialog { background-color: #F1F5F9; }
            QLabel { color: #172B4D; }
            QLineEdit {
                background-color: #FFFFFF; color: #172B4D;
                border: 1px solid #94A3B8; border-radius: 7px;
                padding: 8px 10px; selection-background-color: #2563EB;
                selection-color: #FFFFFF;
            }
            QLineEdit:focus { border: 2px solid #2563EB; }
            QComboBox {
                background-color: #FFFFFF; color: #172B4D;
                border: 1px solid #94A3B8; border-radius: 7px;
                padding: 8px 30px 8px 10px; min-height: 20px;
            }
            QComboBox::drop-down {
                subcontrol-origin: padding; subcontrol-position: top right;
                width: 26px; border-left: 1px solid #CBD5E1;
            }
            QComboBox QAbstractItemView {
                background-color: #FFFFFF; color: #172B4D;
                selection-background-color: #DBEAFE; selection-color: #172B4D;
                border: 1px solid #94A3B8; outline: 0;
            }
        """)
        raiz = QVBoxLayout(self)
        titulo = QLabel("CORRECCIÓN DE ASISTENCIAS")
        titulo.setStyleSheet("font-size:20px;font-weight:800;color:#172B4D;")
        raiz.addWidget(titulo)
        nota = QLabel(
            "Selecciona al empleado, la fecha y el estado correcto. Esta corrección no elimina "
            "ni modifica las entradas y salidas originales; cada cambio queda registrado en una bitácora."
        )
        nota.setWordWrap(True)
        nota.setStyleSheet("color:#475569;")
        raiz.addWidget(nota)

        formulario = QGridLayout()
        formulario.addWidget(QLabel("Empleado:"), 0, 0)
        self.empleado = QComboBox()
        self.empleado.setMinimumWidth(300)
        formulario.addWidget(self.empleado, 0, 1)
        formulario.addWidget(QLabel("Fecha (AAAA-MM-DD):"), 0, 2)
        self.fecha = QLineEdit(datetime.now().strftime("%Y-%m-%d"))
        self.fecha.setMaximumWidth(150)
        self.fecha.setMinimumHeight(38)
        self.fecha.setStyleSheet("QLineEdit { background-color:#FFFFFF; color:#172B4D; border:1px solid #64748B; border-radius:7px; padding:8px 10px; selection-background-color:#2563EB; selection-color:#FFFFFF; }")
        formulario.addWidget(self.fecha, 0, 3)
        formulario.addWidget(QLabel("Estado:"), 1, 0)
        self.estado = QComboBox()
        self.estado.addItems(["ASISTENCIA", "FALTA", "RETARDO"])
        self.estado.setMinimumHeight(38)
        self.estado.setMinimumWidth(160)
        self.estado.setStyleSheet("QComboBox { background-color:#FFFFFF; color:#172B4D; border:1px solid #64748B; border-radius:7px; padding:7px 30px 7px 10px; } QComboBox::drop-down { width:26px; border-left:1px solid #CBD5E1; } QComboBox QAbstractItemView { background-color:#FFFFFF; color:#172B4D; selection-background-color:#DBEAFE; selection-color:#172B4D; border:1px solid #64748B; outline:0; }")
        self.estado.setView(QListView())
        formulario.addWidget(self.estado, 1, 1)
        formulario.addWidget(QLabel("Motivo / descripción:"), 1, 2)
        self.motivo = QLineEdit()
        self.motivo.setMinimumHeight(38)
        self.motivo.setStyleSheet("QLineEdit { background-color:#FFFFFF; color:#172B4D; border:1px solid #64748B; border-radius:7px; padding:8px 10px; selection-background-color:#2563EB; selection-color:#FFFFFF; }")
        self.motivo.setPlaceholderText("Ej. Justificante autorizado, corrección de captura...")
        formulario.addWidget(self.motivo, 1, 3)
        raiz.addLayout(formulario)

        botones = QHBoxLayout()
        guardar = QPushButton("GUARDAR CORRECCIÓN")
        guardar.setStyleSheet("QPushButton{background:#15803D;color:white;padding:10px 18px;border:0;border-radius:7px;font-weight:bold;} QPushButton:hover{background:#166534;}")
        guardar.clicked.connect(self.guardar)
        actualizar = QPushButton("ACTUALIZAR HISTORIAL")
        actualizar.clicked.connect(self.cargar_historial)
        cerrar = QPushButton("CERRAR")
        cerrar.clicked.connect(self.accept)
        botones.addWidget(guardar)
        botones.addWidget(actualizar)
        botones.addStretch()
        botones.addWidget(cerrar)
        raiz.addLayout(botones)

        raiz.addWidget(QLabel("BITÁCORA DE CORRECCIONES (más recientes primero)"))
        self.tabla = QTableWidget(0, 7)
        self.tabla.setHorizontalHeaderLabels(["FECHA", "EMPLEADO", "ESTADO ANTERIOR", "ESTADO NUEVO", "MOTIVO", "MODIFICÓ", "FECHA DE CAMBIO"])
        self.tabla.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeToContents)
        self.tabla.horizontalHeader().setStretchLastSection(True)
        self.tabla.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.tabla.setSelectionBehavior(QAbstractItemView.SelectRows)
        raiz.addWidget(self.tabla, 1)
        self.cargar_empleados()
        self.cargar_historial()

    def cargar_empleados(self):
        self.empleado.clear()
        with conectar_bd() as c:
            filas = c.execute("SELECT id, nombre, puesto FROM empleados ORDER BY nombre COLLATE NOCASE").fetchall()
        for fila in filas:
            self.empleado.addItem(f"{fila['nombre']} — {fila['puesto']}", int(fila['id']))

    def cargar_historial(self):
        try:
            filas = obtener_historial_ajustes_asistencia(300)
        except Exception as exc:
            QMessageBox.warning(self, "No se pudo cargar", str(exc))
            return
        self.tabla.setRowCount(len(filas))
        for r, fila in enumerate(filas):
            vals = [fila["fecha"], fila["nombre"], fila["estado_anterior"] or "—", fila["estado_nuevo"], fila["motivo"] or "—", fila["modificado_por"], fila["fecha_modificacion"]]
            for col, valor in enumerate(vals):
                self.tabla.setItem(r, col, QTableWidgetItem(str(valor)))

    def guardar(self):
        empleado_id = self.empleado.currentData()
        if empleado_id is None:
            QMessageBox.warning(self, "Falta empleado", "No hay empleados disponibles para corregir.")
            return
        try:
            fecha = self.fecha.text().strip()
            guardar_ajuste_asistencia(empleado_id, fecha, self.estado.currentText(), self.motivo.text(), self.usuario)
            QMessageBox.information(self, "Corrección guardada", "El estado diario quedó actualizado. Los movimientos originales se conservaron.")
            self.motivo.clear()
            self.cargar_historial()
        except Exception as exc:
            QMessageBox.warning(self, "No se pudo guardar", str(exc))


class VentanaBaseDatos(QMainWindow):

    def __init__(self, usuario="Usuario", sesion_id=None):
        super().__init__()

        self.usuario = usuario
        self.sesion_id = sesion_id
        self.permisos = obtener_permisos_usuario(usuario)
        self._parpadeo_reportes = False
        self._parpadeo_alarmas = False

        self.setWindowTitle("FRUTERÍA ANDRADE - Base de datos")
        self.setMinimumSize(860, 580)

        self.setStyleSheet("""
            QMainWindow {
                background-color: #F1F5F9;
            }
        """)

        central = FondoConLogo()
        self.setCentralWidget(central)

        principal = QVBoxLayout(central)
        principal.setContentsMargins(0, 0, 0, 0)
        principal.setSpacing(0)

        encabezado = QFrame()
        encabezado.setFixedHeight(82)
        encabezado.setStyleSheet("background-color: #14243A;")

        header = QHBoxLayout(encabezado)
        header.setContentsMargins(28, 10, 28, 10)

        marca_layout = QVBoxLayout()
        marca = QLabel("FRUTERÍA ANDRADE")
        marca.setStyleSheet("""
            color: white;
            font-size: 22px;
            font-weight: bold;
        """)
        subtitulo = QLabel("BASE DE DATOS DE PERSONAL")
        subtitulo.setStyleSheet("""
            color: #A9BCD3;
            font-size: 10px;
            letter-spacing: 2px;
        """)
        marca_layout.addWidget(marca)
        marca_layout.addWidget(subtitulo)

        boton_regresar = QPushButton("←  Regresar")
        boton_regresar.setCursor(Qt.PointingHandCursor)
        boton_regresar.setStyleSheet("""
            QPushButton {
                background-color: #2563EB;
                color: white;
                border: none;
                border-radius: 8px;
                padding: 11px 16px;
                font-weight: bold;
            }
            QPushButton:hover {
                background-color: #1D4ED8;
            }
        """)
        boton_regresar.clicked.connect(self.regresar)

        header.addLayout(marca_layout)
        header.addStretch()
        header.addWidget(boton_regresar)
        principal.addWidget(encabezado)

        contenido = QWidget()
        layout = QVBoxLayout(contenido)
        layout.setContentsMargins(30, 24, 30, 25)
        layout.setSpacing(14)

        titulo = QLabel("Personal registrado")
        titulo.setStyleSheet("""
            color: #172B4D;
            font-size: 27px;
            font-weight: bold;
        """)

        descripcion = QLabel(
            "Selecciona una persona para consultar sus datos, turno y su historial de asistencia."
        )
        descripcion.setStyleSheet("color: #64748B; font-size: 13px;")

        barra = QHBoxLayout()
        self.busqueda = QLineEdit()
        self.busqueda.setPlaceholderText("Buscar por nombre, puesto, turno o cuenta clave...")
        self.busqueda.setFixedHeight(42)
        self.busqueda.setStyleSheet("""
            QLineEdit {
                background-color: white;
                color: #172B4D;
                border: 1px solid #CBD5E1;
                border-radius: 8px;
                padding: 9px 12px;
                font-size: 13px;
            }
            QLineEdit:focus {
                border: 1px solid #2563EB;
            }
        """)
        self.busqueda.textChanged.connect(self.cargar_empleados)

        self.total_label = QLabel()
        self.total_label.setStyleSheet("""
            color: #2563EB;
            background-color: #DBEAFE;
            border-radius: 8px;
            padding: 10px 14px;
            font-weight: bold;
        """)

        barra.addWidget(self.busqueda, 1)
        barra.addWidget(self.total_label)

        self.tabla = QTableWidget()
        self.tabla.setColumnCount(6)
        self.tabla.setHorizontalHeaderLabels([
            "NOMBRE", "PUESTO", "TURNO", "CUENTA CLAVE", "ESTADO", "REGISTROS"
        ])
        self.tabla.horizontalHeader().setSectionResizeMode(
            QHeaderView.Stretch
        )
        self.tabla.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.tabla.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.tabla.setSelectionMode(QAbstractItemView.SingleSelection)
        self.tabla.verticalHeader().setVisible(False)
        self.tabla.setAlternatingRowColors(True)
        self.tabla.setShowGrid(False)
        self.tabla.setStyleSheet("""
            QTableWidget {
                background-color: white;
                alternate-background-color: #F8FAFC;
                color: #334155;
                border: 1px solid #E2E8F0;
                border-radius: 10px;
                selection-background-color: #DBEAFE;
                selection-color: #172B4D;
                font-size: 13px;
            }
            QHeaderView::section {
                background-color: #14243A;
                color: white;
                padding: 13px 8px;
                border: none;
                font-size: 11px;
                font-weight: bold;
            }
            QTableWidget::item {
                padding: 9px;
            }
        """)
        self.tabla.cellDoubleClicked.connect(self.abrir_persona)

        pie_acciones = QHBoxLayout()
        pie_acciones.setSpacing(12)

        nota = QLabel("Doble clic en una persona para consultar su expediente.")
        nota.setStyleSheet("color: #64748B; font-size: 12px;")

        # Botón REPORTES abajo en Personal registrado
        puede_reportes = self.permisos.get("acceso_reportes", False)
        self.btn_reportes = QPushButton("⚠  REPORTES")
        self.btn_reportes.setFixedHeight(42)
        self.btn_reportes.setEnabled(puede_reportes)
        self.btn_reportes.setCursor(
            Qt.PointingHandCursor if puede_reportes else Qt.ForbiddenCursor
        )
        self.btn_reportes.clicked.connect(self.abrir_reportes)

        # Botón ALARMAS abajo en Personal registrado
        puede_alarmas = self.permisos.get("acceso_alarmas", False)
        self.btn_alarmas = QPushButton("🔔  ALARMAS")
        self.btn_alarmas.setFixedHeight(42)
        self.btn_alarmas.setEnabled(puede_alarmas)
        self.btn_alarmas.setCursor(
            Qt.PointingHandCursor if puede_alarmas else Qt.ForbiddenCursor
        )
        self.btn_alarmas.clicked.connect(self.abrir_alarmas)

        boton_ver = QPushButton("VER EXPEDIENTE  →")
        boton_ver.setFixedHeight(42)
        boton_ver.setCursor(Qt.PointingHandCursor)
        boton_ver.setStyleSheet("""
            QPushButton {
                background-color: #2563EB;
                color: white;
                border: none;
                border-radius: 8px;
                padding: 10px 18px;
                font-weight: bold;
            }
            QPushButton:hover {
                background-color: #1D4ED8;
            }
        """)
        boton_ver.clicked.connect(self.ver_seleccionado)

        self.btn_administrar_empleados = QPushButton("⚙  ADMINISTRAR EMPLEADOS")
        self.btn_administrar_empleados.setFixedHeight(42)
        self.btn_administrar_empleados.setCursor(Qt.PointingHandCursor)
        self.btn_administrar_empleados.setStyleSheet("""
            QPushButton { background:#176B45; color:#FFFFFF; border:0;
                border-radius:8px; padding:10px 16px; font-weight:800; }
            QPushButton:hover { background:#21865A; color:#FFFFFF; }
            QPushButton:pressed { background:#125536; color:#FFFFFF; }
            QPushButton:disabled { background:#E2E8F0; color:#64748B; }
        """)
        puede_administrar = self.permisos.get("acceso_editar_empleados", False)
        self.btn_administrar_empleados.setVisible(puede_administrar)
        self.btn_administrar_empleados.clicked.connect(self.abrir_administracion_empleados)

        self.btn_corregir_asistencias = QPushButton("✎  CORREGIR ASISTENCIAS")
        self.btn_corregir_asistencias.setFixedHeight(42)
        self.btn_corregir_asistencias.setCursor(Qt.PointingHandCursor)
        self.btn_corregir_asistencias.setStyleSheet("QPushButton{background:#0F766E;color:white;border:0;border-radius:8px;padding:10px 14px;font-weight:bold;} QPushButton:hover{background:#115E59;}")
        puede_corregir = self.permisos.get("acceso_editar_asistencias", False)
        self.btn_corregir_asistencias.setVisible(puede_corregir)
        self.btn_corregir_asistencias.clicked.connect(self.abrir_correccion_asistencias)

        pie_acciones.addWidget(nota)
        pie_acciones.addStretch()
        pie_acciones.addWidget(self.btn_reportes)
        pie_acciones.addWidget(self.btn_alarmas)
        pie_acciones.addWidget(self.btn_administrar_empleados)
        pie_acciones.addWidget(self.btn_corregir_asistencias)
        pie_acciones.addWidget(boton_ver)

        layout.addWidget(titulo)
        layout.addWidget(descripcion)
        layout.addLayout(barra)
        layout.addWidget(self.tabla, 1)
        layout.addLayout(pie_acciones)

        principal.addWidget(contenido)

        self.cargar_empleados()

        # Temporizador para parpadeo de Reportes y Alarmas
        self.timer_parpadeo = QTimer(self)
        self.timer_parpadeo.timeout.connect(self._actualizar_parpadeo)
        self.timer_parpadeo.start(550)
        self._actualizar_parpadeo()

    def _actualizar_parpadeo(self):
        # 1. Reportes
        puede_rep = self.permisos.get("acceso_reportes", False)
        if not puede_rep:
            self.btn_reportes.setText("🔒  REPORTES (Sin acceso)")
            self.btn_reportes.setStyleSheet("""
                QPushButton:disabled {
                    background-color: #E2E8F0;
                    color: #94A3B8;
                    border: 1px solid #CBD5E1;
                    border-radius: 8px;
                    padding: 10px 16px;
                    font-weight: bold;
                }
            """)
        else:
            pendientes = contar_reportes_pendientes()
            if pendientes > 0:
                self._parpadeo_reportes = not self._parpadeo_reportes
                self.btn_reportes.setText(f"⚠  REPORTES ({pendientes})")
                if self._parpadeo_reportes:
                    self.btn_reportes.setStyleSheet("""
                        QPushButton {
                            background-color: #D97706;
                            color: #FFFFFF;
                            border: 2px solid #92400E;
                            border-radius: 8px;
                            padding: 10px 18px;
                            font-weight: 800;
                        }
                    """)
                else:
                    self.btn_reportes.setStyleSheet("""
                        QPushButton {
                            background-color: #FDE68A;
                            color: #78350F;
                            border: 2px solid #D97706;
                            border-radius: 8px;
                            padding: 10px 18px;
                            font-weight: 800;
                        }
                    """)
            else:
                self.btn_reportes.setText("📋  REPORTES")
                self.btn_reportes.setStyleSheet("""
                    QPushButton {
                        background-color: #475569;
                        color: #FFFFFF;
                        border: none;
                        border-radius: 8px;
                        padding: 10px 18px;
                        font-weight: bold;
                    }
                    QPushButton:hover { background-color: #334155; }
                """)

        # 2. Alarmas
        puede_alm = self.permisos.get("acceso_alarmas", False)
        if not puede_alm:
            self.btn_alarmas.setText("🔒  ALARMAS (Sin acceso)")
            self.btn_alarmas.setStyleSheet("""
                QPushButton:disabled {
                    background-color: #E2E8F0;
                    color: #94A3B8;
                    border: 1px solid #CBD5E1;
                    border-radius: 8px;
                    padding: 10px 16px;
                    font-weight: bold;
                }
            """)
        else:
            activas = contar_alarmas_activas()
            if activas > 0:
                self._parpadeo_alarmas = not self._parpadeo_alarmas
                self.btn_alarmas.setText(f"🔔  ALARMAS ({activas})")
                if self._parpadeo_alarmas:
                    self.btn_alarmas.setStyleSheet("""
                        QPushButton {
                            background-color: #DC2626;
                            color: #FFFFFF;
                            border: 2px solid #7F1D1D;
                            border-radius: 8px;
                            padding: 10px 18px;
                            font-weight: 800;
                        }
                    """)
                else:
                    self.btn_alarmas.setStyleSheet("""
                        QPushButton {
                            background-color: #FEF08A;
                            color: #991B1B;
                            border: 2px solid #DC2626;
                            border-radius: 8px;
                            padding: 10px 18px;
                            font-weight: 800;
                        }
                    """)
            else:
                self.btn_alarmas.setText("🔔  ALARMAS")
                self.btn_alarmas.setStyleSheet("""
                    QPushButton {
                        background-color: #64748B;
                        color: #FFFFFF;
                        border: none;
                        border-radius: 8px;
                        padding: 10px 18px;
                        font-weight: bold;
                    }
                    QPushButton:hover { background-color: #475569; }
                """)

    def abrir_correccion_asistencias(self):
        permisos_actuales = obtener_permisos_usuario(self.usuario)
        if not permisos_actuales.get("acceso_editar_asistencias", False):
            QMessageBox.warning(self, "Acceso restringido", "Mantenimiento no te ha autorizado a corregir asistencias.")
            return
        registrar_actividad(self.usuario, "Abrió la corrección de asistencias históricas")
        dlg = VentanaCorreccionAsistencias(self.usuario, self)
        dlg.exec()

    def abrir_administracion_empleados(self):
        # Este permiso abre únicamente la pestaña de empleados de Mantenimiento.
        # Las pestañas de usuarios, reportes e historial no quedan disponibles.
        permisos_actuales = obtener_permisos_usuario(self.usuario)
        if not permisos_actuales.get("acceso_editar_empleados", False):
            QMessageBox.warning(
                self, "Acceso restringido",
                "Mantenimiento no te ha autorizado a administrar empleados."
            )
            return
        registrar_actividad(self.usuario, "Abrió administración de empleados desde Base de datos")
        abrir_ventana_exclusiva(
            VentanaGestionEmpleadosUsuario(self.usuario, self.sesion_id),
            maximizar=True
        )

    def modificar_empleado_seleccionado(self):
        if not obtener_permisos_usuario(self.usuario).get("acceso_editar_empleados", False):
            QMessageBox.warning(self, "Acceso restringido", "Mantenimiento no te ha autorizado a modificar empleados.")
            return
        fila = self.tabla.currentRow()
        if fila < 0:
            QMessageBox.information(self, "Selecciona empleado", "Selecciona primero un empleado de la lista.")
            return
        empleado_id = self.tabla.item(fila, 0).data(Qt.UserRole)
        dlg = VentanaEdicionEmpleadoUsuario(empleado_id, self.usuario, self)
        if dlg.exec() == QDialog.Accepted:
            self.cargar_empleados()
            QMessageBox.information(self, "Datos actualizados", "Los datos del empleado se modificaron correctamente.")

    def abrir_reportes(self):
        if not self.permisos.get("acceso_reportes", False):
            QMessageBox.warning(
                self, "Acceso restringido",
                "No tienes permiso habilitado para consultar la pestaña de Reportes."
            )
            return
        registrar_actividad(self.usuario, "Consultó la lista de reportes de fallas desde Base de datos")
        dlg = VentanaReportesUsuario(self.usuario, self)
        dlg.exec()
        self._actualizar_parpadeo()

    def abrir_alarmas(self):
        if not self.permisos.get("acceso_alarmas", False):
            QMessageBox.warning(
                self, "Acceso restringido",
                "No tienes permiso habilitado para recibir o ver Alarmas."
            )
            return
        registrar_actividad(self.usuario, "Consultó las alarmas desde Base de datos")
        dlg = VentanaAlarmasUsuario(self.usuario, self)
        dlg.exec()
        self._actualizar_parpadeo()

    def regresar(self):
        abrir_ventana_exclusiva(VentanaPrincipal(self.usuario, self.sesion_id), maximizar=True)

    def cargar_empleados(self):
        empleados = obtener_empleados(self.busqueda.text())
        self.tabla.setRowCount(len(empleados))
        self.total_label.setText(f"{len(empleados)} PERSONAS")

        for fila, empleado in enumerate(empleados):
            valores = [
                empleado["nombre"],
                empleado["puesto"],
                empleado["turno"],
                empleado["cuenta_clave"],
                empleado["estado"],
                str(empleado["total_eventos"])
            ]

            for columna, valor in enumerate(valores):
                item = QTableWidgetItem(str(valor))
                item.setData(Qt.UserRole, empleado["id"])
                if columna in (2, 3, 4, 5):
                    item.setTextAlignment(Qt.AlignCenter)
                self.tabla.setItem(fila, columna, item)

    def ver_seleccionado(self):
        fila = self.tabla.currentRow()
        if fila < 0:
            QMessageBox.information(
                self, "Selecciona una persona",
                "Primero selecciona una persona de la lista."
            )
            return

        item = self.tabla.item(fila, 0)
        empleado_id = item.data(Qt.UserRole)
        if self.usuario:
            empleado = obtener_empleado(empleado_id)
            registrar_actividad(self.usuario, f"Consultó expediente del empleado: {empleado['nombre']}")
        ventana = VentanaPersona(empleado_id, self)
        ventana.usuario_actual = self.usuario or "Usuario"
        ventana.aplicar_permisos_correccion()
        ventana.showMaximized()
        ventana.exec()

    def abrir_persona(self, fila, columna):
        item = self.tabla.item(fila, 0)
        if item is None:
            return
        empleado_id = item.data(Qt.UserRole)
        if self.usuario:
            empleado = obtener_empleado(empleado_id)
            registrar_actividad(self.usuario, f"Consultó expediente del empleado: {empleado['nombre']}")
        ventana = VentanaPersona(empleado_id, self)
        ventana.usuario_actual = self.usuario or "Usuario"
        ventana.aplicar_permisos_correccion()
        ventana.showMaximized()
        ventana.exec()

    def closeEvent(self, event):
        if not self.property("_cerrando_por_navegacion"):
            self.regresar()
        event.accept()


# ==========================================
# TARJETAS DEL MENU PRINCIPAL
# ==========================================

class Tarjeta(QFrame):

    def __init__(
        self, titulo, descripcion, icono,
        color, fondo, accion=None, habilitada=True
    ):
        super().__init__()

        self.setObjectName("tarjeta")
        self.setMinimumHeight(210)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)

        borde_color = "#E2E8F0" if habilitada else "#CBD5E1"
        fondo_tarjeta = "white" if habilitada else "#F8FAFC"

        self.setStyleSheet(f"""
            QFrame#tarjeta {{
                background-color: {fondo_tarjeta};
                border: 1px solid {borde_color};
                border-radius: 18px;
            }}
        """)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 18, 22, 18)
        layout.setSpacing(9)

        icono_label = QLabel(icono)
        icono_label.setAlignment(Qt.AlignCenter)
        icono_label.setFixedSize(56, 56)

        icono_label.setStyleSheet(f"""
            background-color: {fondo if habilitada else '#E2E8F0'};
            color: {color if habilitada else '#94A3B8'};
            border-radius: 14px;
            font-size: 28px;
            font-weight: bold;
        """)

        nombre = QLabel(titulo)
        nombre.setStyleSheet(f"""
            font-size: 20px;
            font-weight: bold;
            color: {'#172B4D' if habilitada else '#94A3B8'};
        """)

        texto_desc = descripcion if habilitada else f"{descripcion} (Acceso restringido para este usuario)"
        detalle = QLabel(texto_desc)
        detalle.setWordWrap(True)
        detalle.setStyleSheet("""
            font-size: 13px;
            color: #64748B;
        """)

        boton = QPushButton("INGRESAR  →" if habilitada else "SIN ACCESO")
        boton.setCursor(Qt.PointingHandCursor if habilitada else Qt.ForbiddenCursor)
        boton.setFixedHeight(40)
        boton.setEnabled(habilitada)

        if habilitada:
            boton.setStyleSheet(f"""
                QPushButton {{
                    background-color: {fondo};
                    color: {color};
                    border: none;
                    border-radius: 9px;
                    font-size: 12px;
                    font-weight: bold;
                }}
                QPushButton:hover {{
                    background-color: {color};
                    color: white;
                }}
            """)
        else:
            boton.setStyleSheet("""
                QPushButton:disabled {
                    background-color: #E2E8F0;
                    color: #94A3B8;
                    border: none;
                    border-radius: 9px;
                    font-size: 12px;
                    font-weight: bold;
                }
            """)

        if habilitada:
            if accion:
                boton.clicked.connect(accion)
            else:
                boton.clicked.connect(
                    lambda: QMessageBox.information(
                        self,
                        titulo,
                        f"El módulo {titulo} estará disponible próximamente."
                    )
                )

        layout.addWidget(icono_label)
        layout.addWidget(nombre)
        layout.addWidget(detalle)
        layout.addStretch()
        layout.addWidget(boton)


# ==========================================
# VENTANA PRINCIPAL (TRAS INICIAR SESION)
# ==========================================

def ruta_configuracion_camaras_locales():
    return obtener_carpeta_datos() / "configuracion_camaras.json"


def cargar_configuracion_camaras_locales():
    ruta = ruta_configuracion_camaras_locales()
    try:
        datos = json.loads(ruta.read_text(encoding="utf-8"))
        if isinstance(datos, dict):
            return datos
    except Exception:
        pass
    return {}


def guardar_configuracion_camaras_locales(datos):
    ruta = ruta_configuracion_camaras_locales()
    carpeta = obtener_carpeta_datos()
    carpeta.mkdir(parents=True, exist_ok=True)
    temporal = ruta.with_suffix(".tmp")
    temporal.write_text(json.dumps(datos, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(temporal, ruta)


def obtener_indice_camara_configurado(tipo, predeterminado=None):
    datos = cargar_configuracion_camaras_locales()
    valor = datos.get(tipo, predeterminado)
    try:
        return int(valor) if valor is not None else None
    except (TypeError, ValueError):
        return predeterminado


class VentanaConfigurarCamaras(QDialog):
    """Permite seleccionar y visualizar por separado las cámaras de asistencia y lector."""
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Configuración de cámaras")
        ajustar_a_pantalla(self, 0.88, 0.88, 620, 440)
        self.dispositivos = []
        self.cap = None
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.actualizar_video)
        self.setStyleSheet("QDialog{background:#F1F5F9;} QLabel{color:#172B4D;} QComboBox{background:white;color:#172B4D;padding:8px;border:1px solid #CBD5E1;border-radius:7px;} QPushButton{color:white;background:#0F766E;padding:10px 16px;border:0;border-radius:8px;font-weight:700;} QPushButton:hover{background:#115E59;}")
        root = QVBoxLayout(self)
        titulo = QLabel("CONFIGURACIÓN DE CÁMARAS")
        titulo.setStyleSheet("font-size:24px;font-weight:900;color:#14243A;")
        root.addWidget(titulo)
        ayuda = QLabel("Detecta las cámaras conectadas, visualiza cada una y asigna una para asistencia y otra para escanear códigos.")
        ayuda.setWordWrap(True)
        root.addWidget(ayuda)
        fila = QHBoxLayout()
        self.combo_asistencia = QComboBox()
        self.combo_lector = QComboBox()
        self.combo_vista = QComboBox()
        for texto, combo in (("Cámara para marcar asistencia", self.combo_asistencia), ("Cámara para escanear códigos", self.combo_lector)):
            columna = QVBoxLayout(); etiqueta = QLabel(texto); etiqueta.setStyleSheet("font-weight:800;")
            columna.addWidget(etiqueta); columna.addWidget(combo); fila.addLayout(columna, 1)
        root.addLayout(fila)
        controles = QHBoxLayout()
        self.btn_detectar = QPushButton("BUSCAR CÁMARAS")
        self.btn_detectar.clicked.connect(self.detectar_camaras)
        controles.addWidget(self.btn_detectar)
        controles.addWidget(QLabel("Vista previa:"))
        self.combo_vista.currentIndexChanged.connect(self.cambiar_vista)
        controles.addWidget(self.combo_vista, 1)
        root.addLayout(controles)
        self.video = QLabel("Pulsa BUSCAR CÁMARAS para detectar los dispositivos.")
        self.video.setAlignment(Qt.AlignCenter)
        self.video.setMinimumSize(260, 150)
        self.video.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
        self.video.setStyleSheet("background:#0F172A;color:#E2E8F0;border-radius:12px;font-size:15px;")
        root.addWidget(self.video, 1)
        self.estado = QLabel("La selección se guarda en esta computadora.")
        self.estado.setWordWrap(True)
        root.addWidget(self.estado)
        botones = QHBoxLayout()
        guardar = QPushButton("GUARDAR SELECCIÓN")
        guardar.clicked.connect(self.guardar)
        cerrar = QPushButton("CERRAR")
        cerrar.setStyleSheet("background:#475569;")
        cerrar.clicked.connect(self.reject)
        botones.addStretch(); botones.addWidget(guardar); botones.addWidget(cerrar)
        root.addLayout(botones)
        self.detectar_camaras()

    def detectar_camaras(self):
        self.detener_video()
        self.dispositivos = []
        self.combo_asistencia.clear()
        self.combo_lector.clear()
        self.combo_vista.clear()
        if cv2 is None:
            self.estado.setText("OpenCV no está instalado. Instala opencv-python para usar cámaras.")
            return

        nombres = []
        # Primero intenta obtener los nombres descriptivos de Windows (DirectShow).
        try:
            from pygrabber.dshow_graph import FilterGraph
            nombres = [str(n) for n in FilterGraph().get_input_devices()]
        except Exception:
            nombres = []

        # Si pygrabber no está instalado o falla, detecta los índices directamente
        # con OpenCV. Así la configuración no depende de una librería opcional.
        if nombres:
            candidatos = list(enumerate(nombres))
        else:
            candidatos = []
            max_dispositivos = 10
            for indice in range(max_dispositivos):
                cap = None
                try:
                    backend = getattr(cv2, "CAP_DSHOW", 0)
                    cap = cv2.VideoCapture(indice, backend)
                    if cap is not None and cap.isOpened():
                        ok, frame = cap.read()
                        if ok and frame is not None and getattr(frame, "size", 0):
                            candidatos.append((indice, f"Cámara {indice}"))
                except Exception:
                    pass
                finally:
                    if cap is not None:
                        try:
                            cap.release()
                        except Exception:
                            pass

        self.dispositivos = candidatos
        if not self.dispositivos:
            self.estado.setText("Windows no detectó cámaras disponibles. Conecta las cámaras y pulsa BUSCAR CÁMARAS.")
            self.video.setText("No hay cámaras detectadas.")
            return

        for indice, nombre in self.dispositivos:
            texto = f"{nombre} (dispositivo {indice})"
            self.combo_asistencia.addItem(texto, int(indice))
            self.combo_lector.addItem(texto, int(indice))
            self.combo_vista.addItem(texto, int(indice))

        cfg = cargar_configuracion_camaras_locales()
        for combo, clave in ((self.combo_asistencia, "asistencia"),
                             (self.combo_lector, "lector"),
                             (self.combo_vista, "asistencia")):
            valor = cfg.get(clave)
            pos = combo.findData(valor)
            if pos >= 0:
                combo.setCurrentIndex(pos)

        self.estado.setText(
            f"Se detectaron {len(self.dispositivos)} cámara(s). "
            "Selecciona una para asistencia y otra para códigos de barras; verifica cada una en Vista previa."
        )
        self.abrir_vista_actual()

    def cambiar_vista(self, *_):
        self.abrir_vista_actual()

    def abrir_vista_actual(self):
        self.detener_video()
        indice = self.combo_vista.currentData()
        if indice is None:
            return
        if cv2 is None:
            return
        captura = None
        errores = []
        for backend in (getattr(cv2, "CAP_DSHOW", 0), getattr(cv2, "CAP_MSMF", 0)):
            try:
                cap = cv2.VideoCapture(int(indice), backend)
                if cap is not None and cap.isOpened():
                    cap.set(cv2.CAP_PROP_FRAME_WIDTH, 640); cap.set(cv2.CAP_PROP_FRAME_HEIGHT, 480)
                    for _ in range(15):
                        ok, frame = cap.read()
                        if ok and frame is not None and getattr(frame, "size", 0):
                            captura = cap; break
                        __import__("time").sleep(.08)
                    if captura is not None: break
                    cap.release()
                elif cap is not None: cap.release()
            except Exception as exc:
                errores.append(str(exc))
        if captura is None:
            self.video.setText("No se pudo obtener video de esta cámara. " + " ".join(errores))
            return
        self.cap = captura
        self.video.setText("Conectada. Cargando video…")
        self.timer.start(40)

    def actualizar_video(self):
        if self.cap is None:
            return
        ok, frame = self.cap.read()
        if not ok or frame is None:
            self.video.setText("Se perdió la señal de video.")
            return
        frame = cv2.cvtColor(frame, cv2.COLOR_BGR2RGB)
        h, w, ch = frame.shape
        imagen = QImage(frame.data, w, h, ch*w, QImage.Format_RGB888).copy()
        pix = QPixmap.fromImage(imagen).scaled(self.video.size(), Qt.KeepAspectRatio, Qt.SmoothTransformation)
        self.video.setPixmap(pix)

    def detener_video(self):
        self.timer.stop()
        if self.cap is not None:
            try: self.cap.release()
            except Exception: pass
            self.cap = None
        self.video.setPixmap(QPixmap())

    def guardar(self):
        asistencia = self.combo_asistencia.currentData()
        lector = self.combo_lector.currentData()
        if asistencia is None or lector is None:
            QMessageBox.warning(self, "Faltan cámaras", "Detecta y selecciona una cámara para cada función.")
            return
        datos = cargar_configuracion_camaras_locales()
        datos.update({"asistencia": int(asistencia), "lector": int(lector),
                      "nombre_asistencia": self.combo_asistencia.currentText(),
                      "nombre_lector": self.combo_lector.currentText()})
        try:
            guardar_configuracion_camaras_locales(datos)
            self.estado.setText("Selección guardada. La próxima vez que abras asistencia y el lector se utilizarán estas cámaras.")
            QMessageBox.information(self, "Configuración guardada", "Las cámaras quedaron asignadas correctamente en esta computadora.")
            self.accept()
        except Exception as exc:
            QMessageBox.warning(self, "No se pudo guardar", str(exc))

    def closeEvent(self, event):
        self.detener_video()
        event.accept()



def ruta_configuracion_cierre_lector():
    return obtener_carpeta_datos() / "configuracion_cierre_lector.json"


def cargar_configuracion_cierre_lector():
    """La contraseña se guarda como hash; al instalar por primera vez usa 1234."""
    ruta = ruta_configuracion_cierre_lector()
    try:
        datos = json.loads(ruta.read_text(encoding="utf-8"))
        if isinstance(datos, dict):
            return datos
    except Exception:
        pass
    return {
        "requiere_password": True,
        "password_hash": hashlib.sha256("1234".encode("utf-8")).hexdigest()
    }


def guardar_configuracion_cierre_lector(password=None, quitar=False):
    actual = cargar_configuracion_cierre_lector()
    if quitar:
        actual = {"requiere_password": False, "password_hash": ""}
    elif password is not None:
        clave = str(password).strip()
        if len(clave) < 4:
            raise ValueError("La contraseña debe tener al menos 4 caracteres.")
        actual = {
            "requiere_password": True,
            "password_hash": hashlib.sha256(clave.encode("utf-8")).hexdigest()
        }
    ruta = ruta_configuracion_cierre_lector()
    carpeta = obtener_carpeta_datos()
    _aplicar_proteccion_so(carpeta, bloquear=False)
    temporal = ruta.with_suffix(".tmp")
    try:
        temporal.write_text(json.dumps(actual, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(temporal, ruta)
    finally:
        asegurar_candado_carpeta()
    return actual


def verificar_password_cierre_lector(password):
    cfg = cargar_configuracion_cierre_lector()
    if not cfg.get("requiere_password", True):
        return True
    esperado = str(cfg.get("password_hash", "")).strip()
    recibido = hashlib.sha256(str(password).strip().encode("utf-8")).hexdigest()
    return bool(esperado) and hmac.compare_digest(esperado, recibido)


class VentanaPrecioExistencia(QDialog):
    """Lector de códigos de barras para consulta de precio y existencia."""

    def __init__(self, usuario="Usuario", parent=None):
        super().__init__(parent)
        self.usuario = usuario
        self.cap = None
        self.timer_video = QTimer(self)
        self.timer_video.timeout.connect(self.procesar_frame)
        self.detector_codigo = None
        self.ultimo_codigo = ""
        self.ultimo_escaneo_ts = 0.0
        self._autorizando_cierre = False
        self._cierre_autorizado = False
        self._solicitud_cierre_boton = False
        self.setWindowTitle("Frutería Andrade | Valor Express")
        ajustar_a_pantalla(self, ancho_pct=0.97, alto_pct=0.94, min_w=720, min_h=520)
        self.setMinimumSize(720, 520)
        self.setStyleSheet("""
            QDialog { background:#F1F5F9; }
            QFrame#lectorHeader { background:#102B24; border-radius:18px; }
            QLabel#lectorTitulo { color:white; font-size:25px; font-weight:900; }
            QLabel#lectorSubtitulo { color:#C5E8D5; font-size:12px; }
            QFrame#panelCamara { background:#071B18; border:2px solid #2D7656; border-radius:20px; }
            QLabel#vistaCamara { color:#D1FAE5; background:#071B18; border:0; font-size:16px; }
            QFrame#panelResultado { background:white; border:1px solid #D7E3DC; border-radius:18px; }
            QLabel#resultadoEtiqueta { color:#64748B; font-size:11px; font-weight:800; letter-spacing:1px; }
            QLabel#resultadoValor { color:#163B2C; font-size:22px; font-weight:900; }
            QLabel#estadoLector { color:#166534; background:#DCFCE7; border-radius:10px; padding:10px; font-weight:700; }
            QLineEdit { background:white; color:#172B4D; border:1px solid #CBD5E1; border-radius:10px; padding:11px; font-size:14px; }
            QPushButton { color:white; border:0; border-radius:10px; padding:11px 18px; font-weight:800; }
            QPushButton#btnBuscar { background:#16734B; }
            QPushButton#btnBuscar:hover { background:#105B3A; }
            QPushButton#btnCerrar { background:#334155; }
            QPushButton#btnCerrar:hover { background:#1E293B; }
        """)

        root = QVBoxLayout(self)
        root.setContentsMargins(12, 10, 12, 10)
        root.setSpacing(10)

        header = QFrame(); header.setObjectName("lectorHeader")
        h = QHBoxLayout(header); h.setContentsMargins(24, 16, 24, 16)
        icono = QLabel("▥"); icono.setStyleSheet("color:#A7F3D0;font-size:40px;font-weight:900;")
        titulos = QVBoxLayout()
        titulo = QLabel("VALOR EXPRESS"); titulo.setObjectName("lectorTitulo")
        subtitulo = QLabel("CONSULTA PRODUCTOS Y ESCANEA CÓDIGOS DE BARRAS")
        subtitulo.setObjectName("lectorSubtitulo")
        titulos.addWidget(titulo); titulos.addWidget(subtitulo)
        h.addWidget(icono); h.addLayout(titulos, 1)
        chip = QLabel("LECTOR DE PRODUCTOS")
        chip.setStyleSheet("color:#14532D;background:#BBF7D0;border-radius:10px;padding:9px 12px;font-size:10px;font-weight:900;")
        h.addWidget(chip)
        root.addWidget(header)

        contenido = QHBoxLayout()
        contenido.setSpacing(16)

        # Cámara a la izquierda: mantiene el espacio principal de la ventana.
        camara_panel = QFrame(); camara_panel.setObjectName("panelCamara")
        cam_lay = QVBoxLayout(camara_panel); cam_lay.setContentsMargins(12, 12, 12, 12)
        self.vista = QLabel("Preparando cámara USB…")
        self.vista.setObjectName("vistaCamara")
        self.vista.setAlignment(Qt.AlignCenter)
        self.vista.setMinimumSize(260, 190)
        self.vista.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
        cam_lay.addWidget(self.vista, 1)
        self.estado = QLabel("Identificando la misma cámara USB utilizada por el checador…")
        self.estado.setStyleSheet("color:#BBF7D0;font-size:12px;padding:5px;")
        cam_lay.addWidget(self.estado)
        contenido.addWidget(camara_panel, 7)

        # Panel de operación a la derecha.
        panel_derecho = QFrame()
        panel_derecho.setObjectName("panelDerechoLector")
        panel_derecho.setMinimumWidth(270)
        panel_derecho.setMaximumWidth(420)
        panel_derecho.setStyleSheet("""
            QFrame#panelDerechoLector { background:#F8FBF9; border:1px solid #D8E5DE; border-radius:18px; }
            QLabel#datoCuriosoTitulo { color:#14532D; font-size:15px; font-weight:900; }
            QLabel#datoCuriosoTexto { color:#29483B; font-size:13px; }
            QLabel#datoCuriosoContador { color:#6B8B7B; font-size:10px; font-weight:800; }
        """)
        derecha = QVBoxLayout(panel_derecho)
        derecha.setContentsMargins(14, 14, 14, 14)
        derecha.setSpacing(10)

        etiqueta_busqueda = QLabel("CONSULTAR PRODUCTO")
        etiqueta_busqueda.setStyleSheet("color:#315B48;font-size:11px;font-weight:900;letter-spacing:1px;")
        derecha.addWidget(etiqueta_busqueda)

        self.entrada_codigo = QLineEdit()
        self.entrada_codigo.setPlaceholderText("Código de barras o nombre…")
        self.entrada_codigo.textChanged.connect(self.actualizar_sugerencias_producto)
        self.entrada_codigo.returnPressed.connect(self.buscar_codigo_manual)
        derecha.addWidget(self.entrada_codigo)

        fila_acciones = QHBoxLayout()
        btn_buscar = QPushButton("⌕  BUSCAR"); btn_buscar.setObjectName("btnBuscar")
        btn_buscar.clicked.connect(self.buscar_codigo_manual)
        btn_cerrar = QPushButton("CERRAR"); btn_cerrar.setObjectName("btnCerrar")
        btn_cerrar.clicked.connect(self.cerrar_desde_boton)
        fila_acciones.addWidget(btn_buscar, 1)
        fila_acciones.addWidget(btn_cerrar)
        derecha.addLayout(fila_acciones)

        # Tabla flotante de sugerencias: se superpone, no empuja cámara ni resultados.
        self.lista_sugerencias = QTableWidget(0, 2, self)
        self.lista_sugerencias.setWindowFlags(Qt.Widget)
        self.lista_sugerencias.setHorizontalHeaderLabels(["PRODUCTO", "CÓDIGO"])
        self.lista_sugerencias.setVisible(False)
        self.lista_sugerencias.setAlternatingRowColors(True)
        self.lista_sugerencias.setShowGrid(False)
        self.lista_sugerencias.setWordWrap(False)
        self.lista_sugerencias.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.lista_sugerencias.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.lista_sugerencias.setSelectionMode(QAbstractItemView.SingleSelection)
        self.lista_sugerencias.verticalHeader().setVisible(False)
        self.lista_sugerencias.verticalHeader().setDefaultSectionSize(38)
        self.lista_sugerencias.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.lista_sugerencias.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.lista_sugerencias.setVerticalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        self.lista_sugerencias.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.lista_sugerencias.setStyleSheet("""
            QTableWidget { background:#FFFFFF; alternate-background-color:#F7FAF9;
                color:#142B25; border:1px solid #C9D8D2; border-radius:13px;
                font-size:13px; selection-background-color:#DDF5E7;
                selection-color:#14532D; outline:0; }
            QHeaderView::section { background:#123B30; color:#E9FFF3; border:0;
                padding:10px 12px; font-size:10px; font-weight:900; }
            QTableWidget::item { padding:8px 12px; border:0; }
            QScrollBar:vertical { background:#F1F5F3; width:10px; margin:4px; border-radius:5px; }
            QScrollBar::handle:vertical { background:#8EB6A0; min-height:26px; border-radius:5px; }
        """)
        self.lista_sugerencias.cellClicked.connect(self.seleccionar_sugerencia_producto)

        resultado = QFrame(); resultado.setObjectName("panelResultado")
        r = QGridLayout(resultado)
        r.setContentsMargins(13, 12, 13, 12)
        r.setHorizontalSpacing(10); r.setVerticalSpacing(8)
        for indice, (etq, attr) in enumerate((
            ("CÓDIGO LEÍDO", "codigo_valor"), ("PRODUCTO", "producto_valor"),
            ("PRECIO", "precio_valor"), ("EXISTENCIA", "existencia_valor")
        )):
            fila, col = divmod(indice, 2)
            celda = QVBoxLayout()
            lab = QLabel(etq); lab.setObjectName("resultadoEtiqueta")
            val = QLabel("—"); val.setObjectName("resultadoValor"); val.setWordWrap(True)
            val.setStyleSheet("font-size:17px;")
            setattr(self, attr, val)
            celda.addWidget(lab); celda.addWidget(val)
            r.addLayout(celda, fila, col)
        derecha.addWidget(resultado)

        self.estado_resultado = QLabel("Centra el código de barras dentro de la vista de la cámara.")
        self.estado_resultado.setObjectName("estadoLector")
        self.estado_resultado.setWordWrap(True)
        derecha.addWidget(self.estado_resultado)

        dato_panel = QFrame()
        dato_panel.setStyleSheet("""
            QFrame { background:qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 #F0FDF4,stop:1 #D9F3E3);
                border:1px solid #A7D9B8; border-radius:17px; }
        """)
        dato_lay = QVBoxLayout(dato_panel)
        dato_lay.setContentsMargins(15, 13, 15, 13)
        dato_lay.setSpacing(8)
        dato_encabezado = QHBoxLayout()
        dato_icono = QLabel("✦"); dato_icono.setStyleSheet("color:#16804A;background:#C7F0D4;border-radius:12px;padding:5px;font-size:17px;font-weight:900;")
        dato_titulo = QLabel("¿SABÍAS QUE…?"); dato_titulo.setObjectName("datoCuriosoTitulo")
        dato_encabezado.addWidget(dato_icono); dato_encabezado.addWidget(dato_titulo, 1)
        dato_lay.addLayout(dato_encabezado)
        self.dato_curioso_texto = QLabel()
        self.dato_curioso_texto.setObjectName("datoCuriosoTexto")
        self.dato_curioso_texto.setWordWrap(True)
        self.dato_curioso_texto.setMinimumHeight(76)
        self.dato_curioso_texto.setStyleSheet("color:#1F4934;font-size:13px;font-weight:600;line-height:1.35;")
        dato_lay.addWidget(self.dato_curioso_texto)
        self.dato_curioso_contador = QLabel()
        self.dato_curioso_contador.setStyleSheet("color:#397451;font-size:10px;font-weight:900;letter-spacing:1px;")
        self.dato_curioso_contador.setObjectName("datoCuriosoContador")
        dato_lay.addWidget(self.dato_curioso_contador)
        derecha.addWidget(dato_panel, 1)

        self.datos_curiosos = [
            "La naranja aporta vitamina C, que contribuye al funcionamiento normal del sistema inmunitario.",
            "La zanahoria contiene betacaroteno, que el cuerpo puede convertir en vitamina A, importante para la visión.",
            "El jitomate aporta licopeno, un antioxidante natural que también le da su color rojo.",
            "El plátano aporta potasio, mineral que participa en la función muscular y nerviosa.",
            "El brócoli contiene fibra, vitamina C y vitamina K.",
            "La papaya contiene papaína, una enzima que ayuda a descomponer proteínas.",
            "La sandía tiene un alto contenido de agua y contribuye a la hidratación.",
            "La espinaca aporta folato, hierro y vitamina K.",
            "La guayaba aporta vitamina C y fibra.",
            "El aguacate contiene grasas monoinsaturadas y fibra.",
            "El pepino tiene mucha agua y es una opción fresca para complementar las comidas.",
            "La fresa aporta vitamina C y compuestos antioxidantes.",
            "La calabaza contiene carotenoides y fibra, según la variedad.",
            "La piña contiene bromelina, un conjunto de enzimas que ayudan a digerir proteínas.",
            "La coliflor aporta fibra y vitamina C.",
            "El mango aporta vitaminas A y C, además de fibra.",
            "La cebolla contiene compuestos vegetales como la quercetina.",
            "Las uvas contienen polifenoles, especialmente en la piel de las variedades oscuras.",
            "El camote es fuente de betacaroteno y fibra.",
            "Comer frutas y verduras variadas aporta distintos nutrientes; combinar colores ayuda a tener variedad."
        ]
        self.indice_dato_curioso = 0
        self.mostrar_dato_curioso()
        self.timer_datos_curiosos = QTimer(self)
        self.timer_datos_curiosos.timeout.connect(self.mostrar_dato_curioso)
        self.timer_datos_curiosos.start(40000)

        contenido.addWidget(panel_derecho, 4)
        root.addLayout(contenido, 1)

        if cv2 is not None:
            try:
                if hasattr(cv2, "barcode_BarcodeDetector"):
                    self.detector_codigo = cv2.barcode_BarcodeDetector()
            except Exception:
                self.detector_codigo = None
        self.setWindowState(self.windowState() | Qt.WindowFullScreen)
        QTimer.singleShot(0, self.showFullScreen)
        QTimer.singleShot(250, self.iniciar_camara)

    def mostrar_dato_curioso(self):
        total = len(self.datos_curiosos)
        indice = self.indice_dato_curioso % total
        self.dato_curioso_texto.setText(self.datos_curiosos[indice])
        self.dato_curioso_contador.setText(f"{indice + 1:02d} / {total:02d}  •  FRUTAS Y VERDURAS")
        self.indice_dato_curioso = (indice + 1) % total

    def actualizar_sugerencias_producto(self, texto):
        texto = str(texto or "").strip()
        if not texto:
            self.lista_sugerencias.setRowCount(0)
            self.lista_sugerencias.hide()
            return
        # Solo sugerir por nombre; los códigos completos se consultan al presionar Buscar.
        if texto.isdigit() and len(texto) >= 5:
            self.lista_sugerencias.hide()
            return
        try:
            with conectar_bd() as conexion:
                filas = conexion.execute(
                    "SELECT nombre, codigo_barras FROM productos "
                    "WHERE LOWER(nombre) LIKE LOWER(?) OR LOWER(nombre) LIKE LOWER(?) "
                    "ORDER BY CASE WHEN LOWER(nombre) LIKE LOWER(?) THEN 0 ELSE 1 END, nombre LIMIT 20",
                    (texto + "%", "%" + texto + "%", texto + "%")
                ).fetchall()
            self.lista_sugerencias.setRowCount(len(filas))
            for fila, producto in enumerate(filas):
                nombre = QTableWidgetItem(str(producto["nombre"]))
                nombre.setData(Qt.UserRole, str(producto["codigo_barras"]))
                codigo = QTableWidgetItem(str(producto["codigo_barras"]))
                self.lista_sugerencias.setItem(fila, 0, nombre)
                self.lista_sugerencias.setItem(fila, 1, codigo)
            if filas:
                punto = self.entrada_codigo.mapTo(self, QPoint(0, self.entrada_codigo.height() + 5))
                ancho = min(self.entrada_codigo.width() + 2, max(300, self.width() - punto.x() - 28))
                alto = min(len(filas), 6) * 38 + self.lista_sugerencias.horizontalHeader().height() + 4
                self.lista_sugerencias.setGeometry(punto.x(), punto.y(), ancho, alto)
                self.lista_sugerencias.show()
                self.lista_sugerencias.raise_()
            else:
                self.lista_sugerencias.hide()
        except Exception:
            self.lista_sugerencias.hide()

    def seleccionar_sugerencia_producto(self, fila, columna):
        item = self.lista_sugerencias.item(fila, 0)
        if item is None:
            return
        codigo = str(item.data(Qt.UserRole) or "").strip()
        self.lista_sugerencias.hide()
        if codigo:
            self.entrada_codigo.setText(codigo)
            self.consultar_producto(codigo)

    def iniciar_camara(self):
        if cv2 is None:
            self.estado.setText("OpenCV no está instalado. Instala opencv-python.")
            self.vista.setText("No se puede iniciar la cámara.")
            return
        captura = None
        try:
            from pygrabber.dshow_graph import FilterGraph
            dispositivos = FilterGraph().get_input_devices()
            nombres = [str(n) for n in dispositivos]
            normalizados = [n.casefold() for n in nombres]
            dicota = [i for i, n in enumerate(normalizados) if "dicota" in n or "d31841" in n]
            claves_usb = ("usb", "logitech", "c920", "c922", "brio", "lifecam", "streamcam", "razer", "elgato", "obsbot", "anker", "emeet", "a4tech", "rapoo")
            candidatos = dicota or [i for i, n in enumerate(normalizados) if any(k in n for k in claves_usb)]
            if not candidatos:
                internas = ("integrated", "built-in", "builtin", "internal", "truevision", "facetime", "ir camera")
                candidatos = [i for i, n in enumerate(normalizados) if not any(k in n for k in internas)]
            if not candidatos:
                raise RuntimeError("No pude identificar la cámara USB. Verifica que esté conectada.")
            indice = obtener_indice_camara_configurado("lector", candidatos[-1])
            if indice < 0 or indice >= len(nombres):
                indice = candidatos[-1]
            nombre_usb = nombres[indice]
            errores = []
            backends = []
            if hasattr(cv2, "CAP_DSHOW"): backends.append(("DirectShow", cv2.CAP_DSHOW))
            if hasattr(cv2, "CAP_MSMF"): backends.append(("Media Foundation", cv2.CAP_MSMF))
            for backend_nombre, backend in backends:
                prueba = None
                try:
                    prueba = cv2.VideoCapture(indice, backend)
                    if prueba is None or not prueba.isOpened():
                        errores.append(backend_nombre + ": no abrió")
                        continue
                    try: prueba.set(cv2.CAP_PROP_FOURCC, cv2.VideoWriter_fourcc(*"MJPG"))
                    except Exception: pass
                    prueba.set(cv2.CAP_PROP_FRAME_WIDTH, 640)
                    prueba.set(cv2.CAP_PROP_FRAME_HEIGHT, 480)
                    if hasattr(cv2, "CAP_PROP_BUFFERSIZE"): prueba.set(cv2.CAP_PROP_BUFFERSIZE, 1)
                    frame_ok = None
                    for _ in range(24):
                        ok, frame = prueba.read()
                        if ok and frame is not None and getattr(frame, "size", 0):
                            frame_ok = frame; break
                        __import__("time").sleep(0.10)
                    if frame_ok is not None:
                        captura = prueba; prueba = None
                        break
                    errores.append(backend_nombre + ": sin imagen")
                finally:
                    if prueba is not None:
                        prueba.release()
            if captura is None:
                raise RuntimeError("La cámara USB fue detectada, pero no entregó video. " + " / ".join(errores))
            self.cap = captura
            self.estado.setText(f"Cámara USB conectada: {nombre_usb}. Buscando códigos de barras…")
            self.vista.setText("")
            self.timer_video.start(40)
        except Exception as exc:
            if captura is not None:
                try: captura.release()
                except Exception: pass
            self.estado.setText(str(exc))
            self.vista.setText("No se pudo abrir la cámara USB.")

    def _decodificar_codigo(self, frame):
        # OpenCV contrib: detector integrado cuando está disponible.
        if self.detector_codigo is not None:
            for metodo in ("detectAndDecodeWithType", "detectAndDecode"):
                try:
                    funcion = getattr(self.detector_codigo, metodo, None)
                    if funcion is None:
                        continue
                    resultado = funcion(frame)
                    if isinstance(resultado, tuple):
                        for parte in resultado:
                            if isinstance(parte, str) and parte.strip():
                                return parte.strip()
                            if isinstance(parte, (list, tuple)):
                                for valor in parte:
                                    if isinstance(valor, str) and valor.strip():
                                        return valor.strip()
                except Exception:
                    continue
        # Alternativa compatible si está instalado pyzbar y su biblioteca ZBar.
        try:
            from pyzbar.pyzbar import decode
            codigos = decode(frame)
            if codigos:
                return codigos[0].data.decode("utf-8", errors="ignore").strip()
        except Exception:
            pass
        return ""

    def procesar_frame(self):
        if self.cap is None:
            return
        ok, frame = self.cap.read()
        if not ok or frame is None:
            self.estado.setText("No llega imagen de la cámara. Cierra otras aplicaciones que la estén usando.")
            return
        frame = cv2.flip(frame, 1)
        ahora = __import__("time").monotonic()
        if ahora - self.ultimo_escaneo_ts >= 0.25:
            codigo = self._decodificar_codigo(frame)
            if codigo and (codigo != self.ultimo_codigo or ahora - self.ultimo_escaneo_ts > 2.0):
                self.ultimo_codigo = codigo
                self.ultimo_escaneo_ts = ahora
                self.consultar_producto(codigo)
        # Marco guía central para colocar el código de barras.
        alto, ancho = frame.shape[:2]
        x1, x2 = int(ancho * .18), int(ancho * .82)
        y1, y2 = int(alto * .34), int(alto * .68)
        try:
            cv2.rectangle(frame, (x1, y1), (x2, y2), (80, 230, 150), 2)
            cv2.putText(frame, "COLOCA EL CODIGO AQUI", (x1, max(24, y1 - 12)), cv2.FONT_HERSHEY_SIMPLEX, .55, (160, 255, 200), 2)
            rgb = cv2.cvtColor(frame, cv2.COLOR_BGR2RGB)
            h, w, ch = rgb.shape
            imagen = QImage(rgb.data, w, h, ch * w, QImage.Format_RGB888).copy()
            self.vista.setPixmap(QPixmap.fromImage(imagen).scaled(self.vista.size(), Qt.KeepAspectRatio, Qt.SmoothTransformation))
        except Exception:
            pass

    def buscar_codigo_manual(self):
        codigo = self.entrada_codigo.text().strip()
        if not codigo:
            return
        self.lista_sugerencias.hide()
        try:
            with conectar_bd() as conexion:
                fila = conexion.execute(
                    "SELECT codigo_barras FROM productos WHERE codigo_barras=? LIMIT 1", (codigo,)
                ).fetchone()
                if fila is None:
                    fila = conexion.execute(
                        "SELECT codigo_barras FROM productos WHERE LOWER(nombre)=LOWER(?) LIMIT 1", (codigo,)
                    ).fetchone()
            if fila:
                codigo = str(fila["codigo_barras"])
        except Exception:
            pass
        self.consultar_producto(codigo)

    def consultar_producto(self, codigo):
        self.codigo_valor.setText(codigo)
        self.producto_valor.setText("Buscando…")
        self.precio_valor.setText("—")
        self.existencia_valor.setText("—")
        try:
            with conectar_bd() as conexion:
                fila = conexion.execute(
                    "SELECT nombre, precio, existencia FROM productos WHERE codigo_barras = ? LIMIT 1",
                    (codigo,)
                ).fetchone()
            if fila:
                self.producto_valor.setText(str(fila["nombre"]))
                self.precio_valor.setText(f"${float(fila['precio']):,.2f}")
                self.existencia_valor.setText(str(fila["existencia"]))
                self.estado_resultado.setText("Producto encontrado. Precio y existencia consultados.")
            else:
                self.producto_valor.setText("No registrado")
                self.estado_resultado.setText("Código leído correctamente. No se encontró ese código en el catálogo de productos.")
        except Exception:
            self.producto_valor.setText("Catálogo pendiente")
            self.estado_resultado.setText(
                "El lector capturó el código correctamente. La base actual todavía no tiene conectado un catálogo de productos con precio y existencia; esta pantalla permite probar la lectura."
            )
        self.entrada_codigo.setText(codigo)

    def registrar_producto(self):
        codigo = self.entrada_codigo.text().strip() or self.codigo_valor.text().strip()
        if not codigo:
            codigo, ok = QInputDialog.getText(self, "Registrar producto", "Código de barras:")
            if not ok or not codigo.strip():
                return
            codigo = codigo.strip()
        nombre, ok = QInputDialog.getText(self, "Registrar producto", "Nombre del producto:")
        if not ok or not nombre.strip():
            return
        precio, ok = QInputDialog.getDouble(self, "Registrar producto", "Precio ($):", 0.0, 0.0, 999999.0, 2)
        if not ok:
            return
        existencia, ok = QInputDialog.getInt(self, "Registrar producto", "Existencia:", 0, 0, 1000000)
        if not ok:
            return
        try:
            with conectar_bd() as conexion:
                conexion.execute(
                    "INSERT OR REPLACE INTO productos (codigo_barras, nombre, precio, existencia) VALUES (?, ?, ?, ?)",
                    (codigo, nombre.strip(), float(precio), int(existencia))
                )
            registrar_actividad(self.usuario, f"Registró producto para lector: {codigo}")
            self.consultar_producto(codigo)
            QMessageBox.information(self, "Producto guardado", "El producto quedó guardado para futuras lecturas.")
        except Exception as exc:
            QMessageBox.warning(self, "No se pudo guardar", f"No se pudo registrar el producto:\n{exc}")

    def _autorizar_cierre(self):
        if self._cierre_autorizado:
            return True
        if self._autorizando_cierre:
            return False
        self._autorizando_cierre = True
        try:
            cfg = cargar_configuracion_cierre_lector()
        except Exception:
            self._autorizando_cierre = False
            QMessageBox.warning(self, "No se pudo validar", "No fue posible leer la configuración de contraseña. La ventana permanecerá abierta.")
            return False
        if not cfg.get("requiere_password", True):
            self._cierre_autorizado = True
            self._autorizando_cierre = False
            return True
        dialogo = QDialog(self)
        dialogo.setWindowTitle("Autorización requerida")
        dialogo.setModal(True)
        dialogo.setMinimumWidth(390)
        dialogo.setStyleSheet("""
            QDialog{background:#F8FAFC;}
            QLabel{color:#1F2937;font-size:13px;font-weight:700;}
            QLineEdit{background:#FFFFFF;color:#111827;border:2px solid #94A3B8;
                border-radius:8px;padding:11px;font-size:15px;font-weight:800;}
            QPushButton{background:#166534;color:white;border:0;border-radius:8px;
                padding:10px 16px;font-weight:900;}
            QPushButton#cancelar{background:#475569;}
            QCheckBox{color:#1F2937;font-weight:800;}
        """)
        layout = QVBoxLayout(dialogo)
        layout.setContentsMargins(20, 18, 20, 18)
        titulo = QLabel("Para cerrar Valor Express, escribe la contraseña autorizada.")
        titulo.setWordWrap(True)
        layout.addWidget(titulo)
        entrada = QLineEdit()
        entrada.setEchoMode(QLineEdit.Password)
        entrada.setPlaceholderText("Contraseña")
        layout.addWidget(entrada)
        mostrar = QCheckBox("Mostrar contraseña")
        mostrar.toggled.connect(lambda ver: entrada.setEchoMode(QLineEdit.Normal if ver else QLineEdit.Password))
        layout.addWidget(mostrar)
        botones = QHBoxLayout()
        aceptar = QPushButton("AUTORIZAR CIERRE")
        cancelar = QPushButton("CANCELAR")
        cancelar.setObjectName("cancelar")
        aceptar.clicked.connect(dialogo.accept)
        cancelar.clicked.connect(dialogo.reject)
        botones.addWidget(aceptar)
        botones.addWidget(cancelar)
        layout.addLayout(botones)
        entrada.returnPressed.connect(dialogo.accept)
        entrada.setFocus()
        if dialogo.exec() != QDialog.Accepted:
            self._autorizando_cierre = False
            return False
        try:
            password_valida = verificar_password_cierre_lector(entrada.text())
        except Exception:
            password_valida = False
        if not password_valida:
            self._autorizando_cierre = False
            QMessageBox.warning(self, "Contraseña incorrecta", "No se cerró la ventana. Verifica la contraseña configurada en Mantenimiento.")
            return False
        self._cierre_autorizado = True
        self._autorizando_cierre = False
        return True

    def _liberar_recursos_lector(self):
        self.timer_video.stop()
        if hasattr(self, "timer_datos_curiosos"):
            self.timer_datos_curiosos.stop()
        if self.cap is not None:
            try: self.cap.release()
            except Exception: pass
            self.cap = None

    def cerrar_desde_boton(self):
        """Único acceso permitido para solicitar el cierre de Valor Express."""
        self._solicitud_cierre_boton = True
        self.close()

    def accept(self):
        # Evita que Enter u otra acción cierre el diálogo sin usar CERRAR.
        return

    def reject(self):
        # Escape y rechazos del diálogo no deben cerrar esta ventana.
        return

    def closeEvent(self, event):
        # Alt+F4, cierre del sistema o cualquier intento externo se ignora.
        if not self._solicitud_cierre_boton:
            event.ignore()
            return
        if not self._autorizar_cierre():
            self._solicitud_cierre_boton = False
            event.ignore()
            return
        self._liberar_recursos_lector()
        event.accept()


class DialogoProductoInventario(QDialog):

    """Alta y edición de productos, con código de barras numérico e imagen opcional."""

    def __init__(self, parent=None, datos=None, imagen_actual=None):

        super().__init__(parent)

        self.setWindowTitle("Agregar producto" if datos is None else "Modificar producto")

        ajustar_a_pantalla(self, 0.72, 0.78, 440, 380)

        self.imagen_bytes = imagen_actual

        self.formato_imagen = ""

        self.setStyleSheet("""

            QDialog { background:#F4F7F5; }

            QLabel { color:#24352D; font-size:12px; }

            QLabel#tituloForm { color:#174B35; font-size:21px; font-weight:900; }

            QLineEdit, QSpinBox { background:white; color:#172B4D; border:1px solid #CBD5E1; border-radius:8px; padding:9px; font-size:13px; }

            QPushButton { background:#16734B; color:white; border:0; border-radius:8px; padding:10px 14px; font-weight:800; }

            QPushButton#secundario { background:#64748B; }

            QPushButton#eliminarImagen { background:#B45309; }

            QFrame#marcoImagen { background:white; border:1px dashed #A8B9AE; border-radius:10px; }

        """)

        root=QVBoxLayout(self); root.setContentsMargins(22,20,22,20); root.setSpacing(12)

        titulo=QLabel("DATOS DEL PRODUCTO"); titulo.setObjectName("tituloForm"); root.addWidget(titulo)

        form=QFormLayout(); form.setSpacing(10)

        self.nombre=QLineEdit(); self.nombre.setPlaceholderText("Ej. Manzana roja")

        self.precio=QLineEdit(); self.precio.setPlaceholderText("Ej. 25.50")

        self.codigo=QLineEdit(); self.codigo.setPlaceholderText("Escanea o escribe el código de barras")

        self.existencia=QSpinBox(); self.existencia.setRange(0, 100000000); self.existencia.setValue(0)

        form.addRow("Producto:",self.nombre); form.addRow("Precio ($):",self.precio)

        form.addRow("Código de barras (número):",self.codigo); form.addRow("Existencia:",self.existencia)

        root.addLayout(form)

        etiqueta=QLabel("Imagen del código de barras (opcional)"); etiqueta.setStyleSheet("font-weight:800;"); root.addWidget(etiqueta)

        marco=QFrame(); marco.setObjectName("marcoImagen"); ml=QVBoxLayout(marco)

        self.vista_imagen=QLabel("Sin imagen seleccionada"); self.vista_imagen.setAlignment(Qt.AlignCenter); self.vista_imagen.setMinimumHeight(115)

        ml.addWidget(self.vista_imagen); root.addWidget(marco)

        fila=QHBoxLayout()

        btn_img=QPushButton("Seleccionar foto / imagen"); btn_img.clicked.connect(self.seleccionar_imagen)

        btn_quitar=QPushButton("Quitar imagen"); btn_quitar.setObjectName("eliminarImagen"); btn_quitar.clicked.connect(self.quitar_imagen)

        fila.addWidget(btn_img); fila.addWidget(btn_quitar); root.addLayout(fila)

        botones=QHBoxLayout(); botones.addStretch(1)

        cancelar=QPushButton("Cancelar"); cancelar.setObjectName("secundario"); cancelar.clicked.connect(self.reject)

        guardar=QPushButton("Guardar producto"); guardar.clicked.connect(self.validar_y_aceptar)

        botones.addWidget(cancelar); botones.addWidget(guardar); root.addLayout(botones)

        if datos:

            self.nombre.setText(str(datos["nombre"] or "")); self.precio.setText(str(datos["precio"] or 0))

            self.codigo.setText(str(datos["codigo_barras"] or "")); self.existencia.setValue(int(datos["existencia"] or 0))

        if self.imagen_bytes:

            self.mostrar_imagen(self.imagen_bytes)



    def seleccionar_imagen(self):

        ruta,_=QFileDialog.getOpenFileName(self,"Seleccionar imagen del código de barras","","Imágenes (*.png *.jpg *.jpeg *.bmp *.webp)")

        if not ruta: return

        try:

            datos=Path(ruta).read_bytes()

            pix=QPixmap();

            if not pix.loadFromData(datos): raise ValueError("El archivo no es una imagen válida.")

            self.imagen_bytes=datos; self.formato_imagen=Path(ruta).suffix.lower()

            self.mostrar_imagen(datos)

        except Exception as exc:

            QMessageBox.warning(self,"Imagen no válida",f"No se pudo abrir la imagen:\n{exc}")



    def mostrar_imagen(self, datos):

        pix=QPixmap()

        if pix.loadFromData(datos):

            self.vista_imagen.setPixmap(pix.scaled(420,125,Qt.KeepAspectRatio,Qt.SmoothTransformation))

            self.vista_imagen.setText("")



    def quitar_imagen(self):

        self.imagen_bytes=None; self.formato_imagen=""; self.vista_imagen.setPixmap(QPixmap()); self.vista_imagen.setText("Sin imagen seleccionada")



    def validar_y_aceptar(self):

        if not self.nombre.text().strip():

            QMessageBox.warning(self,"Falta el producto","Escribe el nombre del producto."); return

        if not self.codigo.text().strip():

            QMessageBox.warning(self,"Falta el código","Escribe el número del código de barras."); return

        try:

            precio=float(self.precio.text().strip().replace(",","."))

            if precio < 0: raise ValueError()

        except Exception:

            QMessageBox.warning(self,"Precio inválido","Escribe un precio numérico válido, por ejemplo 25.50."); return

        self.accept()



    def obtener_datos(self):

        return {"nombre":self.nombre.text().strip(),"precio":float(self.precio.text().strip().replace(",",".")),

                "codigo_barras":self.codigo.text().strip(),"existencia":int(self.existencia.value()),

                "imagen":self.imagen_bytes,"formato":self.formato_imagen}





class VentanaInventario(QDialog):

    """Catálogo visual de productos conectado a la misma tabla que usa el lector."""

    def __init__(self, usuario="Usuario", parent=None):

        super().__init__(parent); self.usuario=usuario

        self.setWindowTitle("Frutería Andrade | Inventario de productos")
        ajustar_a_pantalla(self, 0.90, 0.88, 720, 500)

        self.setStyleSheet("""

            QDialog { background:#F1F5F9; }

            QFrame#cabeceraInv { background:#123B2D; border-radius:15px; }

            QLabel#tituloInv { color:white; font-size:24px; font-weight:900; }

            QLabel#subInv { color:#CBE8D7; font-size:12px; }

            QFrame#panelTabla { background:white; border:1px solid #DCE5E0; border-radius:14px; }

            QTableWidget { background:white; alternate-background-color:#F5F8F6; color:#24352D; border:0; gridline-color:#E7EEE9; selection-background-color:#D8F3E3; selection-color:#14532D; font-size:13px; }

            QHeaderView::section { background:#E8F1EC; color:#174B35; padding:12px; border:0; font-weight:900; }

            QPushButton { color:white; border:0; border-radius:9px; padding:11px 16px; font-weight:800; }

            QPushButton#agregar { background:#16804F; } QPushButton#modificar { background:#2563A6; }

            QPushButton#eliminar { background:#B93838; } QPushButton#actualizar { background:#475569; }

            QLineEdit { background:white; color:#172B4D; border:1px solid #CBD5E1; border-radius:9px; padding:10px; }

        """)

        root=QVBoxLayout(self); root.setContentsMargins(20,18,20,18); root.setSpacing(13)

        head=QFrame(); head.setObjectName("cabeceraInv"); hl=QHBoxLayout(head); hl.setContentsMargins(22,16,22,16)

        textos=QVBoxLayout(); t=QLabel("INVENTARIO DE PRODUCTOS"); t.setObjectName("tituloInv")

        sub=QLabel("Administra productos, precios y códigos de barras"); sub.setObjectName("subInv")

        textos.addWidget(t); textos.addWidget(sub); hl.addLayout(textos,1)

        self.total=QLabel("0 productos"); self.total.setStyleSheet("color:#D1FAE5;font-weight:900;font-size:13px;"); hl.addWidget(self.total)

        root.addWidget(head)

        barra=QHBoxLayout(); self.buscar=QLineEdit(); self.buscar.setPlaceholderText("Buscar por producto o código de barras..."); self.buscar.textChanged.connect(self.cargar_productos)

        barra.addWidget(self.buscar,1); btn_ref=QPushButton("Actualizar"); btn_ref.setObjectName("actualizar"); btn_ref.clicked.connect(self.cargar_productos); barra.addWidget(btn_ref); root.addLayout(barra)

        panel=QFrame(); panel.setObjectName("panelTabla"); pl=QVBoxLayout(panel); pl.setContentsMargins(10,10,10,10)

        self.tabla=QTableWidget(0,3); self.tabla.setHorizontalHeaderLabels(["PRODUCTO","PRECIO","CÓDIGO DE BARRAS"])

        self.tabla.setAlternatingRowColors(True); self.tabla.setSelectionBehavior(QAbstractItemView.SelectRows); self.tabla.setSelectionMode(QAbstractItemView.SingleSelection)

        self.tabla.setEditTriggers(QAbstractItemView.NoEditTriggers); self.tabla.verticalHeader().setVisible(False)

        self.tabla.horizontalHeader().setSectionResizeMode(0,QHeaderView.Stretch); self.tabla.horizontalHeader().setSectionResizeMode(1,QHeaderView.ResizeToContents); self.tabla.horizontalHeader().setSectionResizeMode(2,QHeaderView.Stretch)

        self.tabla.setMinimumHeight(300); self.tabla.doubleClicked.connect(self.modificar_producto); pl.addWidget(self.tabla); root.addWidget(panel,1)

        acciones=QHBoxLayout()

        for texto,clave,metodo in [("＋ Agregar producto","agregar",self.agregar_producto),("✎ Modificar producto","modificar",self.modificar_producto),("− Eliminar producto","eliminar",self.eliminar_producto)]:

            b=QPushButton(texto); b.setObjectName(clave); b.clicked.connect(metodo); acciones.addWidget(b)

        acciones.addStretch(1); cerrar=QPushButton("Cerrar"); cerrar.setObjectName("actualizar"); cerrar.clicked.connect(self.accept); acciones.addWidget(cerrar)

        root.addLayout(acciones); self.cargar_productos()



    def cargar_productos(self):

        filtro=self.buscar.text().strip() if hasattr(self,"buscar") else ""

        try:

            with conectar_bd() as conexion:

                if filtro:

                    filas=conexion.execute("SELECT id,nombre,precio,codigo_barras FROM productos WHERE nombre LIKE ? OR codigo_barras LIKE ? ORDER BY nombre COLLATE NOCASE",(f"%{filtro}%",f"%{filtro}%")).fetchall()

                else:

                    filas=conexion.execute("SELECT id,nombre,precio,codigo_barras FROM productos ORDER BY nombre COLLATE NOCASE").fetchall()

            self.tabla.setRowCount(0)

            for fila in filas:

                row=self.tabla.rowCount(); self.tabla.insertRow(row)

                valores=(str(fila["nombre"]),f"${float(fila['precio']):,.2f}",str(fila["codigo_barras"]))

                for col,valor in enumerate(valores):

                    item=QTableWidgetItem(valor); item.setData(Qt.UserRole,int(fila["id"]))

                    if col==1: item.setTextAlignment(Qt.AlignRight|Qt.AlignVCenter)

                    self.tabla.setItem(row,col,item)

            self.total.setText(f"{len(filas)} producto(s)")

        except Exception as exc:

            QMessageBox.warning(self,"No se pudo cargar inventario",f"Ocurrió un problema al consultar los productos:\n{exc}")



    def id_seleccionado(self):

        row=self.tabla.currentRow()

        if row<0: return None

        item=self.tabla.item(row,0)

        return item.data(Qt.UserRole) if item else None



    def agregar_producto(self):

        dialogo=DialogoProductoInventario(self)

        if dialogo.exec()!=QDialog.Accepted: return

        self.guardar_producto(dialogo.obtener_datos())



    def modificar_producto(self):

        producto_id=self.id_seleccionado()

        if producto_id is None:

            QMessageBox.information(self,"Selecciona un producto","Primero selecciona un producto de la tabla."); return

        try:

            with conectar_bd() as conexion:

                datos=conexion.execute("SELECT id,nombre,precio,codigo_barras,existencia FROM productos WHERE id=?",(producto_id,)).fetchone()

                img=conexion.execute("SELECT imagen FROM productos_codigos_imagenes WHERE producto_id=?",(producto_id,)).fetchone()

            if not datos: raise ValueError("El producto ya no existe.")

            dialogo=DialogoProductoInventario(self,datos,bytes(img["imagen"]) if img else None)

            if dialogo.exec()!=QDialog.Accepted: return

            nuevo=dialogo.obtener_datos(); nuevo["id"]=producto_id; self.guardar_producto(nuevo)

        except Exception as exc:

            QMessageBox.warning(self,"No se pudo abrir",str(exc))



    def guardar_producto(self, datos):

        try:

            with conectar_bd() as conexion:

                if datos.get("id"):

                    conexion.execute("UPDATE productos SET codigo_barras=?,nombre=?,precio=?,existencia=? WHERE id=?",(datos["codigo_barras"],datos["nombre"],datos["precio"],datos["existencia"],datos["id"]))

                    producto_id=datos["id"]

                else:

                    cur=conexion.execute("INSERT INTO productos (codigo_barras,nombre,precio,existencia) VALUES (?,?,?,?)",(datos["codigo_barras"],datos["nombre"],datos["precio"],datos["existencia"]))

                    producto_id=cur.lastrowid

                if datos.get("imagen"):

                    conexion.execute("INSERT OR REPLACE INTO productos_codigos_imagenes (producto_id,imagen,formato) VALUES (?,?,?)",(producto_id,sqlite3.Binary(datos["imagen"]),datos.get("formato", "")))

                else:

                    conexion.execute("DELETE FROM productos_codigos_imagenes WHERE producto_id=?",(producto_id,))

            registrar_actividad(self.usuario,f"Guardó producto de inventario: {datos['nombre']} ({datos['codigo_barras']})")

            self.cargar_productos(); QMessageBox.information(self,"Producto guardado","El producto se guardó correctamente y ya está disponible para el lector de códigos de barras.")

        except Exception as exc:

            QMessageBox.warning(self,"No se pudo guardar",f"Verifica que el código de barras no esté asignado a otro producto.\n\nDetalle: {exc}")



    def eliminar_producto(self):

        producto_id=self.id_seleccionado()

        if producto_id is None:

            QMessageBox.information(self,"Selecciona un producto","Primero selecciona el producto que deseas eliminar."); return

        nombre=self.tabla.item(self.tabla.currentRow(),0).text()

        respuesta=QMessageBox.question(self,"Confirmar eliminación",f"¿Seguro que deseas eliminar '{nombre}' del inventario?",QMessageBox.Yes|QMessageBox.No,QMessageBox.No)

        if respuesta!=QMessageBox.Yes: return

        try:

            with conectar_bd() as conexion:

                conexion.execute("DELETE FROM productos_codigos_imagenes WHERE producto_id=?",(producto_id,))

                conexion.execute("DELETE FROM productos WHERE id=?",(producto_id,))

            registrar_actividad(self.usuario,f"Eliminó producto de inventario: {nombre}")

            self.cargar_productos()

        except Exception as exc:

            QMessageBox.warning(self,"No se pudo eliminar",str(exc))

class VentanaPrincipal(QMainWindow):

    def __init__(self, usuario, sesion_id=None):
        super().__init__()

        self.usuario = usuario
        self.sesion_id = sesion_id
        self.permisos = obtener_permisos_usuario(usuario)

        self.setWindowTitle("FRUTERÍA ANDRADE")
        self.setMinimumSize(860, 580)

        central = FondoConLogo()
        self.setCentralWidget(central)

        principal = QVBoxLayout(central)
        principal.setContentsMargins(0, 0, 0, 0)
        principal.setSpacing(0)

        encabezado = QFrame()
        encabezado.setFixedHeight(85)
        encabezado.setStyleSheet("background-color: #14243A;")

        header = QHBoxLayout(encabezado)
        header.setContentsMargins(30, 10, 30, 10)

        marca_layout = QVBoxLayout()

        marca = QLabel("FRUTERÍA ANDRADE")
        marca.setStyleSheet("color: white; font-size: 24px; font-weight: bold;")

        subtitulo = QLabel("SISTEMA ADMINISTRATIVO")
        subtitulo.setStyleSheet("color: #A9BCD3; font-size: 10px; letter-spacing: 2px;")

        marca_layout.addWidget(marca)
        marca_layout.addWidget(subtitulo)

        usuario_label = QLabel(f"●  {usuario}")
        usuario_label.setStyleSheet("""
            color: white;
            background-color: #263B55;
            border-radius: 9px;
            padding: 11px;
            font-size: 13px;
            font-weight: bold;
        """)

        boton_salir = QPushButton("↩  Cerrar sesión")
        estilo_boton_salir(boton_salir)
        boton_salir.clicked.connect(self.cerrar_sesion)

        header.addLayout(marca_layout)
        header.addStretch()
        self.indicador_red = QLabel("●  SIN CONFIGURAR")
        self.indicador_red.setStyleSheet("color: #FDE68A; background-color: #263B55; border-radius: 9px; padding: 10px; font-size: 11px; font-weight: bold;")
        header.addWidget(self.indicador_red)
        header.addWidget(usuario_label)
        header.addWidget(boton_salir)

        self.timer_red = QTimer(self)
        self.timer_red.timeout.connect(self.actualizar_estado_red)
        self.timer_red.start(2000)
        self.actualizar_estado_red()

        principal.addWidget(encabezado)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet("QScrollArea { background: transparent; border: none; }")

        contenido = QWidget()
        contenido.setStyleSheet("background: transparent;")
        layout = QVBoxLayout(contenido)
        layout.setContentsMargins(36, 26, 36, 22)
        layout.setSpacing(10)

        bienvenida = QLabel(f"¡Bienvenido, {usuario}!")
        bienvenida.setStyleSheet("color: #172B4D; font-size: 29px; font-weight: bold;")

        instruccion = QLabel("Selecciona el módulo al que deseas ingresar.")
        instruccion.setStyleSheet("color: #64748B; font-size: 14px;")

        layout.addWidget(bienvenida)
        layout.addWidget(instruccion)
        layout.addSpacing(10)

        grid = QGridLayout()
        grid.setSpacing(18)

        grid.addWidget(
            Tarjeta(
                "Base de datos",
                "Consulta personal, turnos, reportes y alarmas.",
                "▤", "#2563EB", "#DBEAFE",
                accion=self.abrir_base_datos,
                habilitada=self.permisos["acceso_base_datos"]
            ), 0, 0
        )

        grid.addWidget(
            Tarjeta(
                "Cámaras",
                "Accede al sistema de videovigilancia y monitoreo.",
                "◉", "#16A34A", "#DCFCE7",
                accion=self.abrir_camaras,
                habilitada=self.permisos["acceso_camaras"]
            ), 0, 1
        )

        grid.addWidget(
            Tarjeta(
                "Inventario",
                "Administra productos, existencias, entradas y salidas.",
                "▣", "#D97706", "#FEF3C7",
                accion=self.abrir_inventario,
                habilitada=self.permisos["acceso_inventario"]
            ), 1, 0
        )

        habilitada_ventas = (
            self.permisos.get("acceso_v_registro", True)
            or self.permisos.get("acceso_v_supervision", False)
        )
        grid.addWidget(
            Tarjeta(
                "Ventas",
                "Registra ventas (V registro) y consulta supervisiones (V supervision).",
                "$", "#9333EA", "#F3E8FF",
                accion=self.abrir_ventas,
                habilitada=habilitada_ventas
            ), 1, 1
        )

        layout.addLayout(grid, 1)

        pie = QLabel("FRUTERÍA ANDRADE  |  Sistema de administración")
        pie.setAlignment(Qt.AlignCenter)
        pie.setStyleSheet("color: #94A3B8; font-size: 11px;")
        layout.addWidget(pie)

        scroll.setWidget(contenido)
        principal.addWidget(scroll, 1)

    def actualizar_estado_red(self):
        ruta_cfg = obtener_ruta_base() / "red_config.json"
        if not ruta_cfg.exists() or enviar_heartbeat is None:
            self.indicador_red.setText("●  SIN CONFIGURAR")
            self.indicador_red.setStyleSheet("color: #FDE68A; background-color: #263B55; border-radius: 9px; padding: 10px; font-size: 11px; font-weight: bold;")
            return
        try:
            respuesta = enviar_heartbeat(ruta_cfg)
            total = int(respuesta.get("conectadas", 0))
            texto = f"●  EN RED · {total} EQUIPO(S)"
            self.indicador_red.setText(texto)
            self.indicador_red.setStyleSheet("color: #BBF7D0; background-color: #14532D; border-radius: 9px; padding: 10px; font-size: 11px; font-weight: bold;")
        except Exception:
            self.indicador_red.setText("●  SIN CONEXIÓN")
            self.indicador_red.setStyleSheet("color: #FECACA; background-color: #7F1D1D; border-radius: 9px; padding: 10px; font-size: 11px; font-weight: bold;")

    def abrir_base_datos(self):
        if not self.permisos["acceso_base_datos"]:
            QMessageBox.warning(self, "Acceso denegado", "No tienes permiso para acceder a Base de datos.")
            return
        registrar_actividad(self.usuario, "Consultó Base de datos de empleados")
        abrir_ventana_exclusiva(VentanaBaseDatos(self.usuario, self.sesion_id), maximizar=True)

    def abrir_camaras(self):
        if not self.permisos["acceso_camaras"]:
            QMessageBox.warning(self, "Acceso denegado", "No tienes permiso para acceder a Cámaras.")
            return
        registrar_actividad(self.usuario, "Ingresó al módulo de Cámaras")
        abrir_ventana_exclusiva(VentanaCamaras(self.usuario, self.sesion_id), maximizar=True)

    def abrir_inventario(self):
        if not self.permisos.get("acceso_inventario", False):
            QMessageBox.warning(self, "Acceso denegado", "No tienes permiso para acceder a Inventario.")
            return
        registrar_actividad(self.usuario, "Ingresó al módulo de Inventario")
        dialogo = VentanaInventario(self.usuario, self)
        dialogo.exec()


    def abrir_ventas(self):
        registrar_actividad(self.usuario, "Ingresó al módulo de Ventas")
        abrir_ventana_exclusiva(VentanaVentas(self.usuario, self.sesion_id), maximizar=True)

    def abrir_precio_existencia(self):
        if not self.permisos.get("acceso_precio_existencia", False):
            QMessageBox.warning(self, "Ventana suspendida", "Mantenimiento ha suspendido Precio / Existencia para tu usuario.")
            return
        registrar_actividad(self.usuario, "Abrió el lector de códigos de barras Precio / Existencia")
        dialogo = VentanaPrecioExistencia(self.usuario, self)
        dialogo.exec()

    def cerrar_sesion(self):
        cerrar_sesion_bd(self.sesion_id, self.usuario)
        abrir_ventana_exclusiva(LoginWindow(), maximizar=False)

    def closeEvent(self, event):
        if not self.property("_cerrando_por_navegacion"):
            cerrar_sesion_bd(self.sesion_id, self.usuario)
            abrir_ventana_exclusiva(LoginWindow(), maximizar=False)
        event.accept()


# ==========================================
# AJUSTES GENERALES (PERMISOS POR USUARIO)
# ==========================================

class VentanaAjustesGenerales(QMainWindow):
    """Permite a Mantenimiento configurar permisos de módulos, V registro, V supervision, Reportes y Alarmas."""

    def __init__(self, sesion_id=None):
        super().__init__()
        self.sesion_id = sesion_id
        self.setWindowTitle("FRUTERÍA ANDRADE - Ajustes Generales")
        self.setMinimumSize(860, 580)

        self.setStyleSheet("""
            QMainWindow {
                background-color: #F1F5F9;
                color: #172B4D;
            }
            QFrame#tarjetaPermisos {
                background-color: #FFFFFF;
                border: 1px solid #CBD5E1;
                border-radius: 14px;
            }
            QTableWidget {
                background-color: #FFFFFF;
                alternate-background-color: #F8FAFC;
                color: #172B4D;
                gridline-color: #E2E8F0;
                border: 1px solid #CBD5E1;
                border-radius: 8px;
                selection-background-color: #DBEAFE;
                selection-color: #172B4D;
                font-size: 12px;
            }
            QHeaderView::section {
                background-color: #14243A;
                color: #FFFFFF;
                padding: 11px 6px;
                border: none;
                font-weight: bold;
            }
            QCheckBox {
                font-size: 13px;
                font-weight: bold;
                color: #172B4D;
                spacing: 6px;
            }
        """)

        central = FondoConLogo()
        self.setCentralWidget(central)

        principal = QVBoxLayout(central)
        principal.setContentsMargins(0, 0, 0, 0)
        principal.setSpacing(0)

        encabezado = QFrame()
        encabezado.setFixedHeight(82)
        encabezado.setStyleSheet("background-color: #14243A;")

        header = QHBoxLayout(encabezado)
        header.setContentsMargins(28, 10, 28, 10)

        titulos = QVBoxLayout()
        titulo = QLabel("AJUSTES GENERALES DE USUARIOS")
        titulo.setStyleSheet("color: white; font-size: 22px; font-weight: bold;")
        subtitulo = QLabel("VENTANAS ACTIVAS O SUSPENDIDAS POR USUARIO")
        subtitulo.setStyleSheet("color: #A9BCD3; font-size: 10px; letter-spacing: 2px;")
        titulos.addWidget(titulo)
        titulos.addWidget(subtitulo)

        btn_regresar = QPushButton("←  Regresar a Mantenimiento")
        btn_regresar.setCursor(Qt.PointingHandCursor)
        btn_regresar.setStyleSheet("""
            QPushButton {
                background-color: #2563EB;
                color: white;
                border: none;
                border-radius: 8px;
                padding: 11px 16px;
                font-weight: bold;
            }
            QPushButton:hover {
                background-color: #1D4ED8;
            }
        """)
        btn_regresar.clicked.connect(self.regresar)

        header.addLayout(titulos)
        header.addStretch()
        header.addWidget(btn_regresar)
        principal.addWidget(encabezado)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet("QScrollArea { background: transparent; border: none; }")

        contenido = QWidget()
        contenido.setStyleSheet("background: transparent;")
        layout = QVBoxLayout(contenido)
        layout.setContentsMargins(28, 22, 28, 22)
        layout.setSpacing(16)

        lbl_info = QLabel(
            "Selecciona un usuario y desmarca las ventanas que quieras suspenderle. "
            "Las casillas marcadas permiten el acceso. Mantenimiento conserva todas las ventanas habilitadas."
        )
        lbl_info.setWordWrap(True)
        lbl_info.setStyleSheet("color: #334155; font-size: 14px; font-weight: 600;")
        layout.addWidget(lbl_info)

        self.tabla_usuarios = QTableWidget(0, 13)
        self.tabla_usuarios.setHorizontalHeaderLabels([
            "USUARIO", "ESTADO", "CÁMARAS", "INVENTARIO",
            "BASE DE DATOS", "V registro", "V supervision", "REPORTES", "ALARMAS",
            "EDITAR EMPLEADOS", "ELIMINAR REPORTES", "CORREGIR ASISTENCIAS",
            "PRECIO / EXISTENCIA"
        ])
        self.tabla_usuarios.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.tabla_usuarios.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.tabla_usuarios.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.tabla_usuarios.setSelectionMode(QAbstractItemView.SingleSelection)
        self.tabla_usuarios.verticalHeader().setVisible(False)
        self.tabla_usuarios.setAlternatingRowColors(True)
        self.tabla_usuarios.currentCellChanged.connect(self.al_seleccionar_fila)
        layout.addWidget(self.tabla_usuarios, 1)

        tarjeta = QFrame()
        tarjeta.setObjectName("tarjetaPermisos")
        t_layout = QVBoxLayout(tarjeta)
        t_layout.setContentsMargins(24, 18, 24, 18)
        t_layout.setSpacing(14)

        self.lbl_usuario_sel = QLabel("Usuario seleccionado: —")
        self.lbl_usuario_sel.setStyleSheet("font-size: 16px; font-weight: bold; color: #172B4D;")
        t_layout.addWidget(self.lbl_usuario_sel)

        checks_layout = QGridLayout()
        checks_layout.setHorizontalSpacing(18)
        checks_layout.setVerticalSpacing(12)

        self.chk_camaras = QCheckBox("Permitir Cámaras")
        self.chk_inventario = QCheckBox("Permitir Inventario")
        self.chk_base_datos = QCheckBox("Permitir Base de datos")
        self.chk_v_registro = QCheckBox("Permitir V registro")
        self.chk_v_supervision = QCheckBox("Permitir V supervision")
        self.chk_reportes = QCheckBox("Permitir Reportes")
        self.chk_alarmas = QCheckBox("Permitir Alarmas")
        self.chk_editar_empleados = QCheckBox("Administrar empleados (agregar, modificar, activar y eliminar)")
        self.chk_eliminar_reportes = QCheckBox("Eliminar reportes")
        self.chk_editar_asistencias = QCheckBox("Corregir estados de asistencia (Asistencia, Falta o Retardo)")
        self.chk_precio_existencia = QCheckBox("Permitir Precio / Existencia (lector de códigos)")

        checks_layout.addWidget(self.chk_camaras, 0, 0)
        checks_layout.addWidget(self.chk_inventario, 0, 1)
        checks_layout.addWidget(self.chk_base_datos, 0, 2)
        checks_layout.addWidget(self.chk_v_registro, 1, 0)
        checks_layout.addWidget(self.chk_v_supervision, 1, 1)
        checks_layout.addWidget(self.chk_reportes, 1, 2)
        checks_layout.addWidget(self.chk_alarmas, 2, 0)
        checks_layout.addWidget(self.chk_editar_empleados, 2, 1)
        checks_layout.addWidget(self.chk_eliminar_reportes, 2, 2)
        checks_layout.addWidget(self.chk_editar_asistencias, 3, 0, 1, 3)
        checks_layout.addWidget(self.chk_precio_existencia, 4, 0, 1, 3)
        t_layout.addLayout(checks_layout)

        botones_layout = QHBoxLayout()
        botones_layout.addStretch()

        self.btn_guardar = QPushButton("GUARDAR PERMISOS")
        self.btn_guardar.setCursor(Qt.PointingHandCursor)
        self.btn_guardar.setMinimumHeight(42)
        self.btn_guardar.setStyleSheet("""
            QPushButton {
                background-color: #16A34A;
                color: white;
                border: none;
                border-radius: 8px;
                padding: 10px 22px;
                font-weight: bold;
            }
            QPushButton:hover {
                background-color: #15803D;
            }
        """)
        self.btn_guardar.clicked.connect(self.guardar_permisos)
        botones_layout.addWidget(self.btn_guardar)
        t_layout.addLayout(botones_layout)

        layout.addWidget(tarjeta)

        # Seguridad independiente para cerrar la ventana pública de Precio / Existencia.
        tarjeta_cierre = QFrame()
        tarjeta_cierre.setObjectName("tarjetaPermisos")
        cierre_lay = QVBoxLayout(tarjeta_cierre)
        cierre_lay.setContentsMargins(24, 18, 24, 18)
        cierre_lay.setSpacing(10)
        titulo_cierre = QLabel("CONTRASEÑA PARA CERRAR PRECIO / EXISTENCIA")
        titulo_cierre.setStyleSheet("font-size:15px;font-weight:900;color:#172B4D;")
        cierre_lay.addWidget(titulo_cierre)
        texto_cierre = QLabel(
            "Configura una contraseña para impedir que se cierre esta ventana sin autorización. "
            "Puedes cambiarla o quitar la protección."
        )
        texto_cierre.setWordWrap(True)
        texto_cierre.setStyleSheet("color:#475569;font-size:12px;")
        cierre_lay.addWidget(texto_cierre)
        fila_clave = QHBoxLayout()
        self.entrada_password_cierre = QLineEdit()
        self.entrada_password_cierre.setEchoMode(QLineEdit.Password)
        self.entrada_password_cierre.setPlaceholderText("Nueva contraseña (mínimo 4 caracteres)")
        self.entrada_password_cierre.setStyleSheet(
            "QLineEdit{background:#FFFFFF;color:#111827;font-size:15px;font-weight:800;"
            "border:2px solid #94A3B8;border-radius:8px;padding:10px;}"
            "QLineEdit:focus{border:2px solid #16804A;}"
        )
        self.chk_mostrar_password_cierre = QCheckBox("Mostrar")
        self.chk_mostrar_password_cierre.setStyleSheet("QCheckBox{color:#1F2937;font-weight:800;padding:6px;}")
        self.chk_mostrar_password_cierre.toggled.connect(
            lambda mostrar: self.entrada_password_cierre.setEchoMode(
                QLineEdit.Normal if mostrar else QLineEdit.Password
            )
        )
        fila_clave.addWidget(self.entrada_password_cierre, 1)
        fila_clave.addWidget(self.chk_mostrar_password_cierre)
        btn_guardar_cierre = QPushButton("GUARDAR / CAMBIAR")
        btn_guardar_cierre.setStyleSheet(
            "QPushButton{background:#15803D;color:white;padding:10px 16px;border-radius:8px;font-weight:bold;}"
            "QPushButton:hover{background:#166534;}"
        )
        btn_guardar_cierre.clicked.connect(self.guardar_password_cierre_lector)
        fila_clave.addWidget(btn_guardar_cierre)
        btn_quitar_cierre = QPushButton("QUITAR CONTRASEÑA")
        btn_quitar_cierre.setStyleSheet(
            "QPushButton{background:#B91C1C;color:white;padding:10px 16px;border-radius:8px;font-weight:bold;}"
            "QPushButton:hover{background:#991B1B;}"
        )
        btn_quitar_cierre.clicked.connect(self.quitar_password_cierre_lector)
        fila_clave.addWidget(btn_quitar_cierre)
        cierre_lay.addLayout(fila_clave)
        self.lbl_estado_password_cierre = QLabel()
        self.lbl_estado_password_cierre.setStyleSheet("color:#166534;font-weight:bold;font-size:12px;")
        cierre_lay.addWidget(self.lbl_estado_password_cierre)
        self.actualizar_estado_password_cierre()
        layout.addWidget(tarjeta_cierre)

        scroll.setWidget(contenido)
        principal.addWidget(scroll, 1)

        self._usuario_actual_id = None
        self.cargar_usuarios()

    def actualizar_estado_password_cierre(self):
        cfg = cargar_configuracion_cierre_lector()
        if cfg.get("requiere_password", True):
            self.lbl_estado_password_cierre.setText("Protección activa. La contraseña está configurada.")
        else:
            self.lbl_estado_password_cierre.setText("Protección desactivada. La ventana podrá cerrarse sin contraseña.")

    def guardar_password_cierre_lector(self):
        clave = self.entrada_password_cierre.text().strip()
        if len(clave) < 4:
            QMessageBox.warning(self, "Contraseña inválida", "Escribe una contraseña de al menos 4 caracteres.")
            return
        try:
            guardar_configuracion_cierre_lector(password=clave)
            self.entrada_password_cierre.clear()
            self.actualizar_estado_password_cierre()
            registrar_actividad("Mantenimiento", "Cambió la contraseña para cerrar Precio / Existencia")
            QMessageBox.information(self, "Contraseña guardada", "La nueva contraseña quedó activa.")
        except Exception as exc:
            QMessageBox.critical(self, "No se pudo guardar", str(exc))

    def quitar_password_cierre_lector(self):
        respuesta = QMessageBox.question(
            self, "Quitar contraseña",
            "¿Deseas quitar la contraseña para cerrar Precio / Existencia? "
            "La ventana podrá cerrarse sin solicitarla.",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No
        )
        if respuesta != QMessageBox.Yes:
            return
        try:
            guardar_configuracion_cierre_lector(quitar=True)
            self.entrada_password_cierre.clear()
            self.actualizar_estado_password_cierre()
            registrar_actividad("Mantenimiento", "Quitó la contraseña para cerrar Precio / Existencia")
            QMessageBox.information(self, "Protección desactivada", "Ya no se solicitará contraseña al cerrar esa ventana.")
        except Exception as exc:
            QMessageBox.critical(self, "No se pudo actualizar", str(exc))

    def cargar_usuarios(self):
        with conectar_bd() as c:
            filas = c.execute("""
                SELECT id, nombre, activo, acceso_camaras, acceso_inventario,
                       acceso_base_datos, acceso_v_registro, acceso_v_supervision,
                       acceso_reportes, acceso_alarmas,
                       acceso_editar_empleados, acceso_eliminar_reportes,
                       acceso_editar_asistencias, acceso_precio_existencia
                FROM usuarios
                ORDER BY nombre
            """).fetchall()

        self.tabla_usuarios.setRowCount(len(filas))
        for r, u in enumerate(filas):
            es_mant = u["nombre"] == "Mantenimiento"
            vals = [
                u["nombre"],
                "Activo" if u["activo"] else "Desactivado",
                "Permitido" if (es_mant or u["acceso_camaras"]) else "Denegado",
                "Permitido" if (es_mant or u["acceso_inventario"]) else "Denegado",
                "Permitido" if (es_mant or u["acceso_base_datos"]) else "Denegado",
                "Permitido" if (es_mant or u["acceso_v_registro"]) else "Denegado",
                "Permitido" if (es_mant or u["acceso_v_supervision"]) else "Denegado",
                "Permitido" if (es_mant or u["acceso_reportes"]) else "Denegado",
                "Permitido" if (es_mant or u["acceso_alarmas"]) else "Denegado",
                "Permitido" if (es_mant or u["acceso_editar_empleados"]) else "Denegado",
                "Permitido" if (es_mant or u["acceso_eliminar_reportes"]) else "Denegado",
                "Permitido" if (es_mant or u["acceso_editar_asistencias"]) else "Denegado",
                "Permitido" if (es_mant or u["acceso_precio_existencia"]) else "Denegado",
            ]
            for col, val in enumerate(vals):
                item = QTableWidgetItem(val)
                item.setData(Qt.UserRole, u["id"])
                item.setTextAlignment(Qt.AlignCenter if col > 0 else Qt.AlignLeft | Qt.AlignVCenter)
                if col >= 2:
                    item.setForeground(QColor("#15803D") if val == "Permitido" else QColor("#DC2626"))
                else:
                    item.setForeground(QColor("#172B4D"))
                self.tabla_usuarios.setItem(r, col, item)

        if filas:
            self.tabla_usuarios.selectRow(0)

    def al_seleccionar_fila(self, fila, col, prev_fila, prev_col):
        if fila < 0:
            self._usuario_actual_id = None
            self.lbl_usuario_sel.setText("Usuario seleccionado: —")
            return

        uid = self.tabla_usuarios.item(fila, 0).data(Qt.UserRole)
        with conectar_bd() as c:
            u = c.execute("""
                SELECT id, nombre, acceso_camaras, acceso_inventario,
                       acceso_base_datos, acceso_v_registro, acceso_v_supervision,
                       acceso_reportes, acceso_alarmas,
                       acceso_editar_empleados, acceso_eliminar_reportes,
                       acceso_editar_asistencias, acceso_precio_existencia
                FROM usuarios WHERE id = ?
            """, (uid,)).fetchone()

        if not u:
            return

        self._usuario_actual_id = u["id"]
        es_mant = u["nombre"] == "Mantenimiento"
        self.lbl_usuario_sel.setText(f"Usuario seleccionado: {u['nombre']}")

        self.chk_camaras.setChecked(True if es_mant else bool(u["acceso_camaras"]))
        self.chk_inventario.setChecked(True if es_mant else bool(u["acceso_inventario"]))
        self.chk_base_datos.setChecked(True if es_mant else bool(u["acceso_base_datos"]))
        self.chk_v_registro.setChecked(True if es_mant else bool(u["acceso_v_registro"]))
        self.chk_v_supervision.setChecked(True if es_mant else bool(u["acceso_v_supervision"]))
        self.chk_reportes.setChecked(True if es_mant else bool(u["acceso_reportes"]))
        self.chk_alarmas.setChecked(True if es_mant else bool(u["acceso_alarmas"]))
        self.chk_editar_empleados.setChecked(True if es_mant else bool(u["acceso_editar_empleados"]))
        self.chk_eliminar_reportes.setChecked(True if es_mant else bool(u["acceso_eliminar_reportes"]))
        self.chk_editar_asistencias.setChecked(True if es_mant else bool(u["acceso_editar_asistencias"]))
        self.chk_precio_existencia.setChecked(True if es_mant else bool(u["acceso_precio_existencia"]))

        for chk in (
            self.chk_camaras, self.chk_inventario, self.chk_base_datos,
            self.chk_v_registro, self.chk_v_supervision, self.chk_reportes, self.chk_alarmas,
            self.chk_editar_empleados, self.chk_eliminar_reportes, self.chk_editar_asistencias,
            self.chk_precio_existencia
        ):
            chk.setEnabled(not es_mant)
        self.btn_guardar.setEnabled(not es_mant)

    def guardar_permisos(self):
        if self._usuario_actual_id is None:
            return
        nombre_u = self.tabla_usuarios.item(self.tabla_usuarios.currentRow(), 0).text()
        guardar_permisos_usuario(
            self._usuario_actual_id,
            self.chk_camaras.isChecked(),
            self.chk_inventario.isChecked(),
            self.chk_base_datos.isChecked(),
            self.chk_v_registro.isChecked(),
            self.chk_v_supervision.isChecked(),
            self.chk_reportes.isChecked(),
            self.chk_alarmas.isChecked(),
            self.chk_editar_empleados.isChecked(),
            self.chk_eliminar_reportes.isChecked(),
            self.chk_editar_asistencias.isChecked(),
            self.chk_precio_existencia.isChecked(),
        )
        registrar_actividad(
            "Mantenimiento",
            f"Actualizó permisos de {nombre_u}: Cámaras={self.chk_camaras.isChecked()}, "
            f"Inventario={self.chk_inventario.isChecked()}, Base de datos={self.chk_base_datos.isChecked()}, "
            f"V registro={self.chk_v_registro.isChecked()}, V supervision={self.chk_v_supervision.isChecked()}, "
            f"Reportes={self.chk_reportes.isChecked()}, Alarmas={self.chk_alarmas.isChecked()}, "
            f"Editar empleados={self.chk_editar_empleados.isChecked()}, "
            f"Eliminar reportes={self.chk_eliminar_reportes.isChecked()}, "
            f"Precio / Existencia={self.chk_precio_existencia.isChecked()}"
        )
        fila_actual = self.tabla_usuarios.currentRow()
        self.cargar_usuarios()
        if 0 <= fila_actual < self.tabla_usuarios.rowCount():
            self.tabla_usuarios.selectRow(fila_actual)
        QMessageBox.information(self, "Permisos guardados", f"Se guardaron los permisos para '{nombre_u}'.")

    def regresar(self):
        abrir_ventana_exclusiva(VentanaMantenimiento(self.sesion_id), maximizar=True)

    def closeEvent(self, event):
        if not self.property("_cerrando_por_navegacion"):
            self.regresar()
        event.accept()



# ==========================================
# REPORTES AUTOMATICOS Y CORREO SMTP
# ==========================================

_CORREO_ENVIO_LOCK = threading.Lock()
_CORREO_ENVIO_EN_CURSO = False
_TIMER_REPORTES_CORREO = None


def ruta_configuracion_correo():
    return obtener_carpeta_datos() / "configuracion_correo.json"


def ruta_carpeta_reportes():
    carpeta = obtener_carpeta_datos() / "reportes_asistencia"
    carpeta.mkdir(parents=True, exist_ok=True)
    (carpeta / "pendientes").mkdir(exist_ok=True)
    (carpeta / "enviados").mkdir(exist_ok=True)
    return carpeta


def _proteger_texto_windows(texto):
    """Protege el secreto con DPAPI de Windows; no guarda la clave en texto plano."""
    if not texto:
        return ""
    if os.name != "nt":
        raise RuntimeError("La protección segura de la contraseña requiere Windows.")
    import ctypes
    from ctypes import wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_byte))]

    raw = texto.encode("utf-8")
    buf = ctypes.create_string_buffer(raw)
    blob_in = DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_byte)))
    blob_out = DATA_BLOB()
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    crypt32.CryptProtectData.argtypes = [ctypes.POINTER(DATA_BLOB), wintypes.LPCWSTR,
        ctypes.POINTER(DATA_BLOB), wintypes.LPVOID, wintypes.LPVOID,
        wintypes.DWORD, ctypes.POINTER(DATA_BLOB)]
    crypt32.CryptProtectData.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
    kernel32.LocalFree.restype = wintypes.HLOCAL
    if not crypt32.CryptProtectData(ctypes.byref(blob_in), "FruteriaAndradeCorreo", None, None, None, 0, ctypes.byref(blob_out)):
        raise OSError("Windows no pudo proteger la contraseña SMTP.")
    try:
        return base64.b64encode(ctypes.string_at(blob_out.pbData, blob_out.cbData)).decode("ascii")
    finally:
        kernel32.LocalFree(blob_out.pbData)


def _desproteger_texto_windows(texto_protegido):
    if not texto_protegido:
        return ""
    if os.name != "nt":
        raise RuntimeError("La protección segura de la contraseña requiere Windows.")
    import ctypes
    from ctypes import wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_byte))]

    raw = base64.b64decode(texto_protegido)
    buf = ctypes.create_string_buffer(raw)
    blob_in = DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_byte)))
    blob_out = DATA_BLOB()
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    crypt32.CryptUnprotectData.argtypes = [ctypes.POINTER(DATA_BLOB), ctypes.POINTER(wintypes.LPWSTR),
        ctypes.POINTER(DATA_BLOB), wintypes.LPVOID, wintypes.LPVOID,
        wintypes.DWORD, ctypes.POINTER(DATA_BLOB)]
    crypt32.CryptUnprotectData.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
    kernel32.LocalFree.restype = wintypes.HLOCAL
    if not crypt32.CryptUnprotectData(ctypes.byref(blob_in), None, None, None, None, 0, ctypes.byref(blob_out)):
        raise OSError("Windows no pudo recuperar la contraseña SMTP guardada.")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData).decode("utf-8")
    finally:
        kernel32.LocalFree(blob_out.pbData)


def cargar_configuracion_correo():
    ruta = ruta_configuracion_correo()
    try:
        datos = json.loads(ruta.read_text(encoding="utf-8"))
        if not isinstance(datos, dict):
            raise ValueError("Configuración inválida")
    except Exception:
        datos = {}
    # Migración de la configuración SMTP anterior de Gmail a Mailjet.
    if str(datos.get("servidor", "")).lower().startswith("smtp.gmail.com"):
        datos["servidor"] = "in-v3.mailjet.com"
        datos["usuario"] = ""
        datos["contrasena_protegida"] = ""
    datos.setdefault("servidor", "in-v3.mailjet.com")
    datos.setdefault("puerto", 587)
    datos.setdefault("usuario", "")
    datos.setdefault("remitente", "Soporte.FruteriaAndrade22@gmail.com")
    datos.setdefault("destinatario", "Morellydaniel12@gmail.com")
    # Migración: sustituye la frecuencia por hasta cuatro horas diarias configurables.
    horarios = datos.get("horarios_envio")
    if not isinstance(horarios, list):
        horarios = ["08:00"]
    horarios = [str(h).strip() for h in horarios if re.fullmatch(r"(?:[01]\d|2[0-3]):[0-5]\d", str(h).strip())][:4]
    datos["horarios_envio"] = horarios or ["08:00"]
    datos.setdefault("envios_programados_fecha", "")
    datos.setdefault("envios_programados_realizados", [])
    datos.setdefault("contrasena_protegida", "")
    return datos


def guardar_configuracion_correo(datos, contrasena):
    if not all(str(datos.get(k, "")).strip() for k in ("servidor", "usuario", "remitente", "destinatario")):
        raise ValueError("Completa servidor, usuario, remitente y destinatario.")
    puerto = int(datos.get("puerto", 587))
    horarios = datos.get("horarios_envio", [])
    if not (1 <= puerto <= 65535):
        raise ValueError("El puerto SMTP no es válido.")
    if not isinstance(horarios, list) or not 1 <= len(horarios) <= 4:
        raise ValueError("Debes configurar por lo menos una hora y como máximo cuatro.")
    horarios = [str(h).strip() for h in horarios if str(h).strip()]
    if not 1 <= len(horarios) <= 4:
        raise ValueError("Debes configurar por lo menos una hora y como máximo cuatro.")
    if any(not re.fullmatch(r"(?:[01]\d|2[0-3]):[0-5]\d", h) for h in horarios):
        raise ValueError("Escribe las horas en formato 24 horas HH:MM, por ejemplo 22:35.")
    if len(set(horarios)) != len(horarios):
        raise ValueError("No repitas la misma hora de envío.")
    horarios.sort()
    anterior = cargar_configuracion_correo()
    if contrasena:
        datos["contrasena_protegida"] = _proteger_texto_windows(contrasena)
    else:
        datos["contrasena_protegida"] = anterior.get("contrasena_protegida", "")
    datos["puerto"] = puerto
    datos["horarios_envio"] = horarios
    ruta = ruta_configuracion_correo()
    temporal = ruta.with_suffix(".tmp")
    carpeta = obtener_carpeta_datos()
    _aplicar_proteccion_so(carpeta, bloquear=False)
    try:
        temporal.write_text(json.dumps(datos, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(temporal, ruta)
    finally:
        asegurar_candado_carpeta()


def guardar_ajuste_asistencia(empleado_id, fecha, estado, motivo, usuario):
    """Guarda el estado corregido y conserva una bitácora de cada modificación."""
    fecha = str(fecha).strip()
    try:
        datetime.strptime(fecha, "%Y-%m-%d")
    except ValueError:
        raise ValueError("La fecha debe tener el formato AAAA-MM-DD.")
    estado = str(estado).strip().upper()
    if estado not in ("ASISTENCIA", "FALTA", "RETARDO"):
        raise ValueError("Selecciona Asistencia, Falta o Retardo.")
    ahora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    motivo = str(motivo or "").strip()[:500]
    usuario = str(usuario or "Usuario").strip()[:100]
    with conectar_bd() as c:
        emp = c.execute("SELECT id, nombre FROM empleados WHERE id=?", (int(empleado_id),)).fetchone()
        if not emp:
            raise ValueError("El empleado seleccionado ya no existe.")
        anterior = c.execute(
            "SELECT estado FROM ajustes_asistencia WHERE empleado_id=? AND fecha=?",
            (int(empleado_id), fecha)
        ).fetchone()
        estado_anterior = anterior["estado"] if anterior else None
        c.execute("""
            INSERT INTO ajustes_asistencia
                (empleado_id, fecha, estado, motivo, modificado_por, fecha_modificacion)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(empleado_id, fecha) DO UPDATE SET
                estado=excluded.estado, motivo=excluded.motivo,
                modificado_por=excluded.modificado_por,
                fecha_modificacion=excluded.fecha_modificacion
        """, (int(empleado_id), fecha, estado, motivo, usuario, ahora))
        c.execute("""
            INSERT INTO historial_ajustes_asistencia
                (empleado_id, fecha, estado_anterior, estado_nuevo, motivo, modificado_por, fecha_modificacion)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (int(empleado_id), fecha, estado_anterior, estado, motivo, usuario, ahora))
    try:
        registrar_actividad(usuario, f"Corrigió asistencia de {emp['nombre']} del {fecha}: {estado}")
    except Exception:
        pass
    return ahora


def obtener_historial_ajustes_asistencia(limite=300):
    with conectar_bd() as c:
        return c.execute("""
            SELECT h.fecha, e.nombre, h.estado_anterior, h.estado_nuevo,
                   h.motivo, h.modificado_por, h.fecha_modificacion
            FROM historial_ajustes_asistencia h
            JOIN empleados e ON e.id = h.empleado_id
            ORDER BY h.id DESC LIMIT ?
        """, (int(limite),)).fetchall()


def obtener_ajuste_asistencia_dia(empleado_id, fecha):
    """Devuelve el estado administrativo corregido para un empleado y fecha, si existe."""
    try:
        with conectar_bd() as c:
            return c.execute("""
                SELECT estado, motivo, modificado_por, fecha_modificacion
                FROM ajustes_asistencia WHERE empleado_id=? AND fecha=?
            """, (int(empleado_id), str(fecha)[:10])).fetchone()
    except Exception:
        return None


def generar_reporte_asistencia(fecha_inicio=None, fecha_fin=None):
    """Genera el resumen acumulado del día actual, sin incluir días anteriores."""
    ahora = datetime.now().replace(microsecond=0)
    inicio_dia = ahora.replace(hour=0, minute=0, second=0).strftime("%Y-%m-%d %H:%M:%S")
    fin = (fecha_fin or ahora.strftime("%Y-%m-%d %H:%M:%S"))
    fecha_hoy = ahora.strftime("%Y-%m-%d")
    horarios_reporte = cargar_horarios_asistencia(forzar=True)
    minuto_actual = ahora.hour * 60 + ahora.minute

    def turno_ya_termino(clave_turno):
        try:
            return minuto_actual >= _hora_a_minutos(horarios_reporte[clave_turno]["salida"])
        except Exception:
            return False

    empleados = []
    movimientos = []
    ajustes = {}
    alarmas_del_reporte = []
    reportes_del_reporte = []
    error_bd = ""
    try:
        with conectar_bd() as conexion:
            empleados = [dict(r) for r in conexion.execute("""
                SELECT id, nombre, puesto, turno
                FROM empleados
                WHERE estado = 'Activo'
                ORDER BY nombre COLLATE NOCASE
            """).fetchall()]
            resultado = conexion.execute("""
                SELECT a.fecha_hora, a.empleado_id, e.nombre, e.puesto, e.turno,
                       a.tipo, a.origen
                FROM asistencias a
                JOIN empleados e ON e.id = a.empleado_id
                WHERE a.fecha_hora >= ? AND a.fecha_hora <= ?
                  AND e.estado = 'Activo'
                ORDER BY a.fecha_hora ASC
            """, (inicio_dia, fin)).fetchall()
            movimientos = [dict(r) for r in resultado]
            try:
                ajustes = {
                    int(r["empleado_id"]): dict(r)
                    for r in conexion.execute("""
                        SELECT empleado_id, estado, motivo, modificado_por, fecha_modificacion
                        FROM ajustes_asistencia WHERE fecha = ?
                    """, (fecha_hoy,)).fetchall()
                }
            except Exception:
                ajustes = {}
            try:
                alarmas_del_reporte = [dict(r) for r in conexion.execute("""
                    SELECT empleado_nombre, tipo_alarma, descripcion, fecha_generacion, atendida
                    FROM alarmas
                    WHERE substr(fecha_generacion,1,10)=? OR atendida=0
                    ORDER BY fecha_generacion DESC
                """, (fecha_hoy,)).fetchall()]
            except Exception:
                alarmas_del_reporte = []
            try:
                reportes_del_reporte = [dict(r) for r in conexion.execute("""
                    SELECT fecha_generacion, reportado_por, descripcion, estado
                    FROM reportes_fallas
                    WHERE substr(fecha_generacion,1,10)=? OR estado!='Resuelto'
                    ORDER BY fecha_generacion DESC
                """, (fecha_hoy,)).fetchall()]
            except Exception:
                reportes_del_reporte = []
    except Exception as exc:
        error_bd = str(exc)
        # En modo sin conexión, usa el padrón local disponible si existe.
        try:
            empleados = [dict(e) for e in obtener_empleados(incluir_inactivos=False)]
        except Exception:
            empleados = []

    # Incluye eventos pendientes de sincronización, limitados al día de hoy.
    try:
        ruta_cola = ruta_cola_registros_offline()
        cola = json.loads(ruta_cola.read_text(encoding="utf-8")) if ruta_cola.exists() else []
        for ev in cola if isinstance(cola, list) else []:
            fecha = str(ev.get("fecha_hora", ""))
            if fecha.startswith(fecha_hoy) and fecha <= fin:
                movimientos.append({
                    "fecha_hora": fecha,
                    "empleado_id": ev.get("empleado_id"),
                    "nombre": ev.get("empleado_nombre", "Empleado pendiente de sincronización"),
                    "puesto": "", "turno": ev.get("turno", ""),
                    "tipo": ev.get("tipo", ""),
                    "origen": ev.get("origen", "CHECADOR_OFFLINE")
                })
    except Exception:
        pass

    movimientos.sort(key=lambda x: str(x.get("fecha_hora", "")))
    por_empleado = {}
    for mov in movimientos:
        clave = mov.get("empleado_id")
        if clave is None:
            clave = "nombre:" + str(mov.get("nombre", "" )).strip().casefold()
        por_empleado.setdefault(clave, []).append(mov)

    asistieron_ids = set()
    for emp in empleados:
        asistieron_ids.add(emp.get("id"))
    asistieron = 0
    faltaron = 0
    lineas = [
        "╔" + "═" * 70 + "╗",
        "║" + obtener_nombre_sucursal().upper().center(70) + "║",
        "║" + "REPORTE OFICIAL DE CONTROL DE ASISTENCIA".center(70) + "║",
        "╚" + "═" * 70 + "╝",
        "",
        f"FECHA DEL REPORTE       : {fecha_hoy}",
        f"PERIODO REVISADO        : 00:00:00 a {ahora.strftime('%H:%M:%S')}",
        "TURNOS CONTEMPLADOS     : MAÑANA Y TARDE",
        f"FECHA Y HORA DE EMISIÓN : {ahora.strftime('%Y-%m-%d %H:%M:%S')}",
        "",
        "RESUMEN GENERAL",
        "─" * 72,
        f"Total de empleados activos: {len(empleados)}",
    ]

    if not empleados and not movimientos:
        lineas += ["", "NO SE PUDO OBTENER EL PADRÓN DE EMPLEADOS.",
                   "Verifica la conexión con la base de datos."]
    elif not movimientos:
        lineas += ["", "DETALLE DE ASISTENCIA POR EMPLEADO", "─" * 72]
        for emp in empleados:
            emp_id = emp.get("id")
            ajuste = ajustes.get(int(emp_id)) if emp_id is not None else None
            turno_clave = "tarde" if str(emp.get("turno") or "Mañana").strip().lower() == "tarde" else "manana"
            turno_nombre = "TARDE" if turno_clave == "tarde" else "MAÑANA"
            lineas += [f"EMPLEADO : {emp.get('nombre', '')}", f"PUESTO   : {emp.get('puesto', '')}", f"TURNO    : {turno_nombre}"]
            if ajuste:
                estado = str(ajuste.get("estado", "")).upper()
                if estado in ("ASISTENCIA", "RETARDO"):
                    asistieron += 1
                elif estado == "FALTA":
                    faltaron += 1
                lineas.append(f"ESTADO   : {estado} (CORRECCIÓN ADMINISTRATIVA)")
                if ajuste.get("motivo"):
                    lineas.append("MOTIVO   : " + str(ajuste.get("motivo")))
            elif turno_ya_termino(turno_clave):
                faltaron += 1
                lineas.append("ESTADO   : FALTA - SIN REGISTRO DE ASISTENCIA")
            else:
                lineas.append("ESTADO   : TURNO EN CURSO - ASISTENCIA PENDIENTE")
            lineas.append("─" * 72)
        lineas.append(f"RESUMEN PARCIAL: Asistencias {asistieron} | Faltas confirmadas {faltaron}")
    else:
        lineas += [f"Movimientos registrados hoy: {len(movimientos)}", "",
                   "ENTRADAS, SALIDAS Y ESTADO POR EMPLEADO", "-" * 62]
        for emp in empleados:
            eventos = [m for m in movimientos if m.get("empleado_id") == emp.get("id")]
            # También contempla eventos offline identificados por nombre.
            if not eventos:
                eventos = [m for m in movimientos if m.get("empleado_id") is None and
                           str(m.get("nombre", "")).strip().casefold() == str(emp.get("nombre", "")).strip().casefold()]
            entradas = [m for m in eventos if str(m.get("tipo", "")).upper() == "ENTRADA"]
            salidas = [m for m in eventos if str(m.get("tipo", "")).upper() == "SALIDA"]
            lineas += [f"EMPLEADO: {emp.get('nombre', '')}",
                       f"Puesto: {emp.get('puesto', '')} | Turno: {emp.get('turno', '')}"]
            if entradas:
                lineas.append("Entrada(s): " + ", ".join(str(x.get("fecha_hora", ""))[-8:] for x in entradas))
            else:
                lineas.append("Entrada: SIN REGISTRO")
            if salidas:
                lineas.append("Salida(s):  " + ", ".join(str(x.get("fecha_hora", ""))[-8:] for x in salidas))
            elif entradas:
                lineas.append("Salida: PENDIENTE")
            else:
                lineas.append("Salida: SIN REGISTRO")
            ajuste = ajustes.get(int(emp.get("id"))) if emp.get("id") is not None else None
            if ajuste:
                estado = str(ajuste.get("estado", "")).upper()
                lineas.append("Estado corregido por administrador: " + estado)
                if ajuste.get("motivo"):
                    lineas.append("Motivo del ajuste: " + str(ajuste.get("motivo")))
                lineas.append(
                    "Modificado por: " + str(ajuste.get("modificado_por", "")) +
                    " | " + str(ajuste.get("fecha_modificacion", ""))
                )
                if estado == "FALTA":
                    faltaron += 1
                else:
                    asistieron += 1
            else:
                if eventos:
                    estado = "ASISTENCIA COMPLETA" if entradas and salidas else ("SIN REGISTRO DE SALIDA" if entradas else "MOVIMIENTO SIN ENTRADA")
                    asistieron += 1
                else:
                    turno_clave = "tarde" if str(emp.get("turno") or "Mañana").strip().lower() == "tarde" else "manana"
                    if turno_ya_termino(turno_clave):
                        estado = "FALTA - SIN REGISTRO"
                        faltaron += 1
                    else:
                        estado = "TURNO EN CURSO - ASISTENCIA PENDIENTE"
                lineas.append("Estado: " + estado)
            lineas.append("-" * 62)
        lineas += [f"RESUMEN: Asistieron {asistieron} | Faltaron {faltaron}"]

    # El resultado de cada turno solo es definitivo después de su hora de salida.
    lineas += ["", "═" * 72, "RESUMEN DE ASISTENCIA POR TURNO".center(72), "═" * 72]
    for turno_clave, turno_nombre in (("manana", "MAÑANA"), ("tarde", "TARDE")):
        personal_turno = [
            emp for emp in empleados
            if ("tarde" if str(emp.get("turno") or "Mañana").strip().lower() == "tarde" else "manana") == turno_clave
        ]
        presentes_turno = 0
        faltas_turno = 0
        pendientes_turno = 0
        for emp in personal_turno:
            emp_id = emp.get("id")
            ajuste = ajustes.get(int(emp_id)) if emp_id is not None else None
            eventos = [m for m in movimientos if m.get("empleado_id") == emp_id]
            if not eventos:
                eventos = [m for m in movimientos if m.get("empleado_id") is None and
                           str(m.get("nombre", "")).strip().casefold() == str(emp.get("nombre", "")).strip().casefold()]
            if ajuste:
                if str(ajuste.get("estado", "")).upper() == "FALTA":
                    faltas_turno += 1
                else:
                    presentes_turno += 1
            elif eventos:
                presentes_turno += 1
            elif turno_ya_termino(turno_clave):
                faltas_turno += 1
            else:
                pendientes_turno += 1
        lineas += [
            f"TURNO {turno_nombre}",
            "─" * 72,
            f"Personal asignado  : {len(personal_turno)}",
            f"Asistencias        : {presentes_turno}",
            f"Faltas confirmadas : {faltas_turno}",
            f"Pendientes         : {pendientes_turno}",
        ]
        if personal_turno and turno_ya_termino(turno_clave) and faltas_turno == len(personal_turno):
            lineas.append(f"*** ATENCIÓN: FALTARON TODOS LOS EMPLEADOS DEL TURNO {turno_nombre}. ***")
        elif personal_turno and not turno_ya_termino(turno_clave):
            hora_salida = horarios_reporte[turno_clave]["salida"]
            lineas.append(f"Estado: TURNO EN CURSO. Las faltas se confirmarán después de las {hora_salida}.")
        elif not personal_turno:
            lineas.append("No hay empleados activos asignados a este turno.")
        lineas.append("")

    if (turno_ya_termino("manana") and turno_ya_termino("tarde")
            and empleados and faltaron == len(empleados)):
        lineas += ["═" * 72,
                   "*** ATENCIÓN: NO SE REGISTRÓ ASISTENCIA DE NINGÚN EMPLEADO DURANTE EL DÍA. ***",
                   "═" * 72]

    lineas += ["", "═" * 72, "ALARMAS Y REPORTES".center(72), "═" * 72]
    if not alarmas_del_reporte and not reportes_del_reporte:
        lineas.append("No se registran alarmas ni reportes pendientes o generados en la fecha indicada.")
    for alarma in alarmas_del_reporte:
        lineas += [
            "TIPO: ALARMA",
            f"Fecha: {alarma.get('fecha_generacion', '')}",
            f"Empleado: {alarma.get('empleado_nombre', '')}",
            f"Clasificación: {alarma.get('tipo_alarma', '')}",
            f"Estado: {'ATENDIDA' if int(alarma.get('atendida', 0) or 0) else 'PENDIENTE'}",
            "Descripción: " + str(alarma.get("descripcion", "")),
            "-" * 62,
        ]
    for reporte in reportes_del_reporte:
        lineas += [
            "TIPO: REPORTE",
            f"Fecha: {reporte.get('fecha_generacion', '')}",
            f"Reportado por: {reporte.get('reportado_por', '')}",
            f"Estado: {reporte.get('estado', 'Pendiente')}",
            "Descripción: " + str(reporte.get("descripcion", "")),
            "-" * 62,
        ]

    if error_bd:
        lineas += ["", "AVISO: No se pudo consultar la base de datos central.", error_bd[:350]]
    lineas += [
        "", "OBSERVACIONES", "─" * 72,
        "• Las faltas se confirman únicamente después de concluir el horario de cada turno.",
        "• Los turnos que continúan dentro de su horario se muestran como pendientes.",
        "• Este documento considera únicamente los movimientos de la fecha indicada.",
        "• Los registros originales permanecen almacenados en la base de datos.",
        "", "═" * 72, "FIN DEL REPORTE".center(72), "═" * 72,
    ]

    nombre = "Asistencia_" + ahora.strftime("%Y%m%d_%H%M%S") + ".txt"
    destino = ruta_carpeta_reportes() / "pendientes" / nombre
    carpeta_datos = obtener_carpeta_datos()
    _aplicar_proteccion_so(carpeta_datos, bloquear=False)
    try:
        destino.write_text("\n".join(lineas), encoding="utf-8-sig")
    finally:
        asegurar_candado_carpeta()
    return destino


def _enviar_archivo_reporte(ruta_archivo, config):
    secreto = _desproteger_texto_windows(config.get("contrasena_protegida", ""))
    if not secreto:
        raise RuntimeError("Falta configurar la contraseña SMTP en Mantenimiento > Correo y reportes.")
    mensaje = EmailMessage()
    mensaje["Subject"] = f"{obtener_nombre_sucursal()} - Reporte de asistencia - {ruta_archivo.stem}"
    mensaje["From"] = config["remitente"]
    mensaje["To"] = config["destinatario"]
    mensaje.set_content(f"Se adjunta el reporte automático de asistencia de {obtener_nombre_sucursal()}, con el apartado de Alarmas y Reportes.")
    mensaje.add_attachment(ruta_archivo.read_bytes(), maintype="text", subtype="plain", filename=ruta_archivo.name)
    contexto = ssl.create_default_context()
    with smtplib.SMTP(config["servidor"], int(config["puerto"]), timeout=25) as servidor:
        servidor.ehlo()
        servidor.starttls(context=contexto)
        servidor.ehlo()
        servidor.login(config["usuario"], secreto)
        servidor.send_message(mensaje)


def intentar_enviar_reportes_pendientes():
    """Envía en segundo plano desde BASE; CHECADOR nunca envía correos."""
    global _CORREO_ENVIO_EN_CURSO
    if es_terminal_checador():
        return
    if not _CORREO_ENVIO_LOCK.acquire(blocking=False):
        return
    _CORREO_ENVIO_EN_CURSO = True

    def trabajo():
        global _CORREO_ENVIO_EN_CURSO
        try:
            config = cargar_configuracion_correo()
            pendientes = sorted((ruta_carpeta_reportes() / "pendientes").glob("*.txt"))
            if not config.get("contrasena_protegida"):
                return
            for archivo in pendientes:
                try:
                    _enviar_archivo_reporte(archivo, config)
                    destino = ruta_carpeta_reportes() / "enviados" / archivo.name
                    carpeta_datos = obtener_carpeta_datos()
                    _aplicar_proteccion_so(carpeta_datos, bloquear=False)
                    try:
                        shutil.move(str(archivo), str(destino))
                    finally:
                        asegurar_candado_carpeta()
                except Exception as exc:
                    log = ruta_carpeta_reportes() / "ultimo_error_envio.txt"
                    log.write_text(datetime.now().strftime("%Y-%m-%d %H:%M:%S") + "\n" + str(exc), encoding="utf-8")
                    break
        finally:
            _CORREO_ENVIO_EN_CURSO = False
            _CORREO_ENVIO_LOCK.release()

    threading.Thread(target=trabajo, name="EnvioReportesFruteria", daemon=True).start()


class VentanaConfigurarCorreo(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Correo y reportes automáticos")
        self.setMinimumWidth(540)
        cfg = cargar_configuracion_correo()
        self.setStyleSheet("QDialog{background:#F1F5F9;} QLabel{color:#172B4D;} QLineEdit,QComboBox{background:white;color:#172B4D;padding:7px;border:1px solid #94A3B8;border-radius:6px;} QPushButton{padding:9px 14px;border-radius:7px;font-weight:bold;background:#176B45;color:white;}")
        layout = QVBoxLayout(self)
        titulo = QLabel("CONFIGURACIÓN DE CORREO AUTOMÁTICO")
        titulo.setStyleSheet("font-size:18px;font-weight:800;color:#14243A;")
        layout.addWidget(titulo)
        nota = QLabel("Los reportes se generan como TXT y quedan pendientes si no hay internet. Mailjet utiliza tu Clave API como usuario SMTP y tu Clave secreta como contraseña SMTP. No uses la contraseña de acceso a Gmail. Servidor: in-v3.mailjet.com · Puerto: 587 · Seguridad: STARTTLS.")
        nota.setWordWrap(True)
        layout.addWidget(nota)
        form = QFormLayout()
        self.servidor = QLineEdit(str(cfg.get("servidor", "in-v3.mailjet.com")))
        self.puerto = QLineEdit(str(cfg.get("puerto", 587)))
        self.usuario = QLineEdit(str(cfg.get("usuario", "")))
        self.usuario.setPlaceholderText("Pega aquí tu Clave API de Mailjet")
        self.remitente = QLineEdit(str(cfg.get("remitente") or "Soporte.FruteriaAndrade22@gmail.com"))
        self.destinatario = QLineEdit(str(cfg.get("destinatario") or "Morellydaniel12@gmail.com"))
        self.contrasena = QLineEdit()
        self.contrasena.setEchoMode(QLineEdit.Password)
        self.contrasena.setPlaceholderText("Pega aquí tu Clave secreta de Mailjet; no es tu contraseña Gmail")
        self.horarios_envio = []
        horarios_guardados = list(cfg.get("horarios_envio", ["08:00"]))[:4]
        for i in range(4):
            campo_hora = QLineEdit(horarios_guardados[i] if i < len(horarios_guardados) else "")
            campo_hora.setPlaceholderText("HH:MM (opcional)" if i else "HH:MM (obligatoria)")
            campo_hora.setMaxLength(5)
            campo_hora.setMinimumWidth(105)
            self.horarios_envio.append(campo_hora)
        form.addRow("Servidor SMTP:", self.servidor)
        form.addRow("Puerto:", self.puerto)
        form.addRow("Usuario de correo:", self.usuario)
        form.addRow("Correo remitente:", self.remitente)
        form.addRow("Enviar reportes a:", self.destinatario)
        form.addRow("Contraseña SMTP:", self.contrasena)
        for i, campo_hora in enumerate(self.horarios_envio, start=1):
            form.addRow(f"Hora de notificación {i}:", campo_hora)
        ayuda_horarios = QLabel("Configura de 1 a 4 horarios diarios en formato de 24 horas. Ejemplo: 22:35. Deja vacíos los horarios que no utilices.")
        ayuda_horarios.setWordWrap(True)
        ayuda_horarios.setStyleSheet("color:#475569;font-size:11px;")
        form.addRow("", ayuda_horarios)
        layout.addLayout(form)
        fila = QHBoxLayout()
        guardar = QPushButton("GUARDAR CONFIGURACIÓN")
        probar = QPushButton("ENVIAR CORREO DE VERIFICACIÓN")
        probar.setStyleSheet("background:#2563EB;color:white;padding:9px 14px;border-radius:7px;")
        cancelar = QPushButton("CANCELAR")
        cancelar.setStyleSheet("background:#64748B;color:white;padding:9px 14px;border-radius:7px;")
        guardar.clicked.connect(self.guardar)
        probar.clicked.connect(self.probar_correo)
        cancelar.clicked.connect(self.reject)
        fila.addWidget(guardar)
        fila.addWidget(probar)
        fila.addWidget(cancelar)
        layout.addLayout(fila)

    def _datos_formulario(self):
        return {
            "servidor": self.servidor.text().strip(),
            "puerto": int(self.puerto.text().strip()),
            "usuario": self.usuario.text().strip(),
            "remitente": self.remitente.text().strip(),
            "destinatario": self.destinatario.text().strip(),
            "horarios_envio": [campo.text().strip() for campo in self.horarios_envio if campo.text().strip()],
        }

    def probar_correo(self):
        if es_terminal_checador():
            QMessageBox.information(
                self,
                "Envíos exclusivos de BASE",
                "El envío de correos está habilitado únicamente en el programa BASE."
            )
            return
        archivo_prueba = None
        try:
            cfg = self._datos_formulario()
            clave = self.contrasena.text()
            if not clave:
                clave = _desproteger_texto_windows(cargar_configuracion_correo().get("contrasena_protegida", ""))
            if not clave:
                raise RuntimeError("Escribe la contraseña SMTP antes de verificar el envío.")
            # La prueba adjunta el reporte real del día, sin esperar al siguiente intervalo.
            ahora = datetime.now().replace(microsecond=0)
            archivo_prueba = generar_reporte_asistencia(None, ahora.strftime("%Y-%m-%d %H:%M:%S"))
            cfg_envio = dict(cfg)
            cfg_envio["contrasena_protegida"] = _proteger_texto_windows(clave)
            mensaje = EmailMessage()
            mensaje["Subject"] = f"VERIFICACIÓN - {obtener_nombre_sucursal()} - Reporte actual de asistencia"
            mensaje["From"] = cfg["remitente"]
            mensaje["To"] = cfg["destinatario"]
            mensaje.set_content(f"Este es el reporte actual de asistencia de {obtener_nombre_sucursal()}. Se adjunta el archivo TXT con entradas, salidas, estados corregidos y el apartado de Alarmas y Reportes.")
            mensaje.add_attachment(archivo_prueba.read_bytes(), maintype="text", subtype="plain", filename=archivo_prueba.name)
            contexto = ssl.create_default_context()
            with smtplib.SMTP(cfg["servidor"], cfg["puerto"], timeout=25) as servidor:
                servidor.ehlo()
                servidor.starttls(context=contexto)
                servidor.ehlo()
                servidor.login(cfg["usuario"], clave)
                servidor.send_message(mensaje)
            # La prueba no debe dejar una copia en cola para que se reenvíe automáticamente.
            try:
                archivo_prueba.unlink(missing_ok=True)
            except Exception:
                pass
            QMessageBox.information(self, "Correo de verificación enviado", "Se envió el correo con el Bloc de notas (.txt) que contiene los registros actuales del día.")
        except Exception as exc:
            if archivo_prueba is not None:
                try:
                    archivo_prueba.unlink(missing_ok=True)
                except Exception:
                    pass
            QMessageBox.warning(self, "No se pudo enviar", "No se pudo generar o enviar el reporte. Revisa la conexión, el remitente verificado y las credenciales SMTP.\n\nDetalle: " + str(exc))

    def guardar(self):
        try:
            cfg = self._datos_formulario()
            guardar_configuracion_correo(cfg, self.contrasena.text())
            QMessageBox.information(self, "Configuración guardada", "La configuración quedó guardada. Se generarán y enviarán los reportes en los horarios diarios indicados.")
            self.accept()
        except Exception as exc:
            QMessageBox.warning(self, "No se pudo guardar", str(exc))


class FiltroCierrePrograma(QObject):
    """La X cierra la aplicación; en BASE solicita confirmación antes de salir."""
    def eventFilter(self, objeto, evento):
        if (
            evento.type() == QEvent.Close
            and isinstance(objeto, QWidget)
            and objeto.isWindow()
            and evento.spontaneous()
            and not isinstance(objeto, QMessageBox)
            and not objeto.property("_cerrando_por_navegacion")
        ):
            app = QApplication.instance()
            if app is not None:
                # En BASE, avisar que al cerrar se interrumpe la comunicación
                # entre los checadores y la base de datos central.
                if not es_terminal_checador():
                    confirmacion = QMessageBox(
                        QMessageBox.Warning,
                        "Confirmar cierre de BASE",
                        "¿Estás seguro de que deseas cerrar por completo el programa BASE?\n\n"
                        "Al cerrarlo se perderá la comunicación entre el CHECADOR y la "
                        "base de datos central. Los registros y la sincronización no "
                        "podrán comunicarse con BASE hasta que vuelva a abrirse.",
                        QMessageBox.NoButton,
                        objeto
                    )
                    boton_cerrar = confirmacion.addButton(
                        "SÍ, CERRAR BASE", QMessageBox.AcceptRole
                    )
                    boton_seguir = confirmacion.addButton(
                        "SEGUIR TRABAJANDO", QMessageBox.RejectRole
                    )
                    confirmacion.setDefaultButton(boton_seguir)
                    confirmacion.exec()
                    if confirmacion.clickedButton() != boton_cerrar:
                        evento.ignore()
                        return True

                for ventana in app.topLevelWidgets():
                    if isinstance(ventana, QWidget):
                        ventana.setProperty("_cerrando_por_navegacion", True)
                QTimer.singleShot(0, app.quit)
        return False


# ==========================================
# VENTANA DE MANTENIMIENTO (4 BOTONES)
# ==========================================



# ==========================================
# CONFIGURACIÓN DE RED (SOLO MANTENIMIENTO)
# ==========================================

def ruta_dispositivos_red_local():
    return obtener_ruta_base() / "configuracion_red_local.json"


def cargar_dispositivos_red_locales():
    try:
        datos = json.loads(ruta_dispositivos_red_local().read_text(encoding="utf-8"))
        lista = datos.get("dispositivos", [])
        return lista if isinstance(lista, list) else []
    except Exception:
        return []


def guardar_dispositivos_red_locales(dispositivos):
    ruta = ruta_dispositivos_red_local()
    temporal = ruta.with_suffix(".tmp")
    temporal.write_text(
        json.dumps({"dispositivos": dispositivos}, ensure_ascii=False, indent=2),
        encoding="utf-8"
    )
    os.replace(temporal, ruta)


def obtener_informacion_red_equipo():
    nombre = socket.gethostname()
    ips = []
    try:
        for resultado in socket.getaddrinfo(nombre, None):
            ip = resultado[4][0]
            if ":" not in ip and not ip.startswith("127.") and ip not in ips:
                ips.append(ip)
    except Exception:
        pass
    try:
        salida = subprocess.run(
            ["ipconfig", "/all"], capture_output=True, text=True, timeout=8, creationflags=_SUBPROCESS_CREATIONFLAGS,
            encoding="cp850", errors="replace"
        )
        detalle = salida.stdout.strip() or salida.stderr.strip()
    except Exception as exc:
        detalle = f"No se pudo leer ipconfig /all: {exc}"
    return nombre, ips, detalle


class VentanaConfiguracionRed(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Frutería Andrade - Configuración de RED")
        self.setMinimumSize(900, 680)
        self.setStyleSheet("""
            QDialog { background:#F1F5F9; }
            QLabel { color:#172B4D; }
            QLineEdit, QTextEdit {
                background:white; color:#172B4D; border:1px solid #CBD5E1;
                border-radius:7px; padding:7px;
            }
            QTableWidget { background:white; color:#172B4D; gridline-color:#E2E8F0; }
            QHeaderView::section {
                background:#14243A; color:white; padding:8px; border:0; font-weight:bold;
            }
            QPushButton {
                background:#2563EB; color:white; border:0; border-radius:7px;
                padding:9px 13px; font-weight:bold;
            }
            QPushButton:hover { background:#1D4ED8; }
            QPushButton#btnVerde { background:#176B45; }
            QPushButton#btnVerde:hover { background:#21865A; }
            QPushButton#btnRojo { background:#B91C1C; }
            QPushButton#btnRojo:hover { background:#991B1B; }
        """)
        raiz = QVBoxLayout(self)

        titulo = QLabel("CONFIGURACIÓN DE RED")
        titulo.setStyleSheet("font-size:23px;font-weight:900;color:#14243A;")
        raiz.addWidget(titulo)
        descripcion = QLabel(
            "Consulta la red de esta computadora, cambia la dirección del servidor "
            "y administra las IP de los demás dispositivos."
        )
        descripcion.setWordWrap(True)
        raiz.addWidget(descripcion)

        nombre, ips, detalle = obtener_informacion_red_equipo()
        resumen = QLabel(
            f"EQUIPO: {nombre}    |    IP(S) LOCAL(ES): "
            + (", ".join(ips) if ips else "No detectadas")
        )
        resumen.setStyleSheet(
            "background:#DBEAFE;color:#1E3A8A;padding:10px;border-radius:8px;font-weight:bold;"
        )
        resumen.setWordWrap(True)
        raiz.addWidget(resumen)

        self.detalle_red = QTextEdit()
        self.detalle_red.setReadOnly(True)
        self.detalle_red.setMinimumHeight(145)
        self.detalle_red.setMaximumHeight(190)
        self.detalle_red.setPlainText(detalle)
        raiz.addWidget(self.detalle_red)

        fila_servidor = QHBoxLayout()
        fila_servidor.addWidget(QLabel("Dirección del servidor:"))
        cfg = obtener_configuracion_red_local()
        self.url_servidor = QLineEdit(str(cfg.get("server_url", "")))
        self.url_servidor.setPlaceholderText("Ejemplo: http://192.168.1.236:8765")
        fila_servidor.addWidget(self.url_servidor, 1)
        self.btn_guardar_servidor = QPushButton("GUARDAR IP")
        self.btn_guardar_servidor.clicked.connect(self.guardar_ip_servidor)
        fila_servidor.addWidget(self.btn_guardar_servidor)
        self.btn_probar_servidor = QPushButton("PROBAR SERVIDOR")
        self.btn_probar_servidor.setObjectName("btnVerde")
        self.btn_probar_servidor.clicked.connect(self.probar_servidor)
        fila_servidor.addWidget(self.btn_probar_servidor)
        raiz.addLayout(fila_servidor)

        self.estado_servidor = QLabel("Servidor sin comprobar.")
        self.estado_servidor.setWordWrap(True)
        self.estado_servidor.setStyleSheet("color:#475569;font-weight:bold;")
        raiz.addWidget(self.estado_servidor)

        raiz.addWidget(QLabel("DISPOSITIVOS REGISTRADOS Y DIRECCIONES IP"))
        self.tabla = QTableWidget(0, 4)
        self.tabla.setHorizontalHeaderLabels(["Dispositivo", "Dirección IP", "Origen", "Estado"])
        self.tabla.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.tabla.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.tabla.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.tabla.horizontalHeader().setSectionResizeMode(3, QHeaderView.Stretch)
        self.tabla.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.tabla.setSelectionMode(QAbstractItemView.SingleSelection)
        self.tabla.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.tabla.verticalHeader().setVisible(False)
        raiz.addWidget(self.tabla, 1)

        botones = QHBoxLayout()
        agregar = QPushButton("AGREGAR IP")
        agregar.clicked.connect(self.agregar_dispositivo)
        editar = QPushButton("MODIFICAR IP")
        editar.clicked.connect(self.modificar_dispositivo)
        eliminar = QPushButton("ELIMINAR IP")
        eliminar.setObjectName("btnRojo")
        eliminar.clicked.connect(self.eliminar_dispositivo)
        probar = QPushButton("COMPROBAR IP SELECCIONADA")
        probar.setObjectName("btnVerde")
        probar.clicked.connect(self.probar_ip_seleccionada)
        probar_todos = QPushButton("COMPROBAR TODAS")
        probar_todos.clicked.connect(self.probar_todas)
        cerrar = QPushButton("CERRAR")
        cerrar.clicked.connect(self.accept)
        for b in (agregar, editar, eliminar, probar, probar_todos, cerrar):
            botones.addWidget(b)
        raiz.addLayout(botones)

        self.cargar_tabla_dispositivos()

    def normalizar_url_servidor(self, valor):
        valor = valor.strip()
        if not valor:
            raise ValueError("Escribe la IP del servidor.")
        if "://" not in valor:
            valor = "http://" + valor
        parsed = urllib.parse.urlparse(valor)
        if not parsed.hostname:
            raise ValueError("La dirección del servidor no es válida.")
        puerto = parsed.port or 8765
        return f"http://{parsed.hostname}:{puerto}"

    def guardar_ip_servidor(self):
        try:
            nueva_url = self.normalizar_url_servidor(self.url_servidor.text())
            ruta = obtener_ruta_base() / "red_config.json"
            datos = json.loads(ruta.read_text(encoding="utf-8"))
            datos["server_url"] = nueva_url
            temporal = ruta.with_suffix(".tmp")
            temporal.write_text(json.dumps(datos, ensure_ascii=False, indent=2), encoding="utf-8")
            os.replace(temporal, ruta)
            self.url_servidor.setText(nueva_url)
            self.estado_servidor.setText(
                "Dirección guardada en esta computadora. Los demás checadores deben recibir "
                "su propia red_config.json con la misma dirección del servidor."
            )
            self.estado_servidor.setStyleSheet("color:#15803D;font-weight:bold;")
        except Exception as exc:
            QMessageBox.warning(self, "No se pudo guardar", str(exc))

    def probar_servidor(self):
        try:
            self.guardar_ip_servidor_sin_mensaje()
            ruta = obtener_ruta_base() / "red_config.json"
            respuesta = enviar_heartbeat(ruta)
            self.estado_servidor.setText(
                f"✓ Servidor conectado. Hay {respuesta.get('conectadas', 0)} equipo(s) conectados."
            )
            self.estado_servidor.setStyleSheet("color:#15803D;font-weight:bold;")
            self.cargar_tabla_dispositivos()
        except Exception as exc:
            self.estado_servidor.setText(f"✕ No se pudo conectar con el servidor: {exc}")
            self.estado_servidor.setStyleSheet("color:#B91C1C;font-weight:bold;")

    def guardar_ip_servidor_sin_mensaje(self):
        nueva_url = self.normalizar_url_servidor(self.url_servidor.text())
        ruta = obtener_ruta_base() / "red_config.json"
        datos = json.loads(ruta.read_text(encoding="utf-8"))
        datos["server_url"] = nueva_url
        temporal = ruta.with_suffix(".tmp")
        temporal.write_text(json.dumps(datos, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(temporal, ruta)
        self.url_servidor.setText(nueva_url)

    def cargar_tabla_dispositivos(self):
        lista = []
        try:
            ruta = obtener_ruta_base() / "red_config.json"
            respuesta = obtener_estado_red(ruta)
            for est in respuesta.get("estaciones", []):
                ip = str(est.get("ip") or "").strip()
                if ip:
                    lista.append({
                        "nombre": est.get("nombre", "Estación"),
                        "ip": ip,
                        "origen": "Detectado por servidor",
                        "estado": "Conectado",
                        "manual": False
                    })
        except Exception:
            pass
        for manual in cargar_dispositivos_red_locales():
            ip = str(manual.get("ip", "")).strip()
            if ip and not any(x["ip"] == ip for x in lista):
                lista.append({
                    "nombre": manual.get("nombre", "Dispositivo"),
                    "ip": ip,
                    "origen": "Agregado manualmente",
                    "estado": "Sin comprobar",
                    "manual": True
                })
        self.dispositivos_mostrados = lista
        self.tabla.setRowCount(len(lista))
        for fila, dato in enumerate(lista):
            for col, clave in enumerate(("nombre", "ip", "origen", "estado")):
                item = QTableWidgetItem(str(dato.get(clave, "")))
                self.tabla.setItem(fila, col, item)

    def fila_seleccionada(self):
        filas = self.tabla.selectionModel().selectedRows()
        return filas[0].row() if filas else None

    def agregar_dispositivo(self):
        nombre, ok = QInputDialog.getText(self, "Agregar dispositivo", "Nombre del equipo:")
        if not ok or not nombre.strip():
            return
        ip, ok = QInputDialog.getText(self, "Agregar dispositivo", "Dirección IP del equipo:")
        if not ok:
            return
        try:
            import ipaddress
            ip = str(ipaddress.ip_address(ip.strip()))
        except Exception:
            QMessageBox.warning(self, "IP no válida", "Escribe una dirección IP válida.")
            return
        manuales = cargar_dispositivos_red_locales()
        manuales = [x for x in manuales if x.get("ip") != ip]
        manuales.append({"nombre": nombre.strip(), "ip": ip})
        guardar_dispositivos_red_locales(manuales)
        self.cargar_tabla_dispositivos()

    def modificar_dispositivo(self):
        fila = self.fila_seleccionada()
        if fila is None:
            QMessageBox.information(self, "Selecciona un equipo", "Selecciona una IP agregada manualmente.")
            return
        dato = self.dispositivos_mostrados[fila]
        if not dato.get("manual"):
            QMessageBox.information(
                self, "Equipo detectado automáticamente",
                "La IP de esta estación la informa el propio equipo al servidor. "
                "Para cambiarla, modifica su configuración de Windows o agrega una IP manual."
            )
            return
        nombre, ok = QInputDialog.getText(
            self, "Modificar dispositivo", "Nombre del equipo:", text=dato["nombre"]
        )
        if not ok or not nombre.strip():
            return
        ip, ok = QInputDialog.getText(
            self, "Modificar dispositivo", "Dirección IP:", text=dato["ip"]
        )
        if not ok:
            return
        try:
            import ipaddress
            ip = str(ipaddress.ip_address(ip.strip()))
        except Exception:
            QMessageBox.warning(self, "IP no válida", "Escribe una dirección IP válida.")
            return
        manuales = cargar_dispositivos_red_locales()
        for item in manuales:
            if item.get("ip") == dato["ip"]:
                item.update({"nombre": nombre.strip(), "ip": ip})
        guardar_dispositivos_red_locales(manuales)
        self.cargar_tabla_dispositivos()

    def eliminar_dispositivo(self):
        fila = self.fila_seleccionada()
        if fila is None:
            QMessageBox.information(self, "Selecciona un equipo", "Selecciona una IP agregada manualmente.")
            return
        dato = self.dispositivos_mostrados[fila]
        if not dato.get("manual"):
            QMessageBox.information(self, "No se puede eliminar", "Los equipos detectados se muestran automáticamente.")
            return
        manuales = [
            x for x in cargar_dispositivos_red_locales()
            if x.get("ip") != dato["ip"]
        ]
        guardar_dispositivos_red_locales(manuales)
        self.cargar_tabla_dispositivos()

    def comprobar_ip(self, ip, fila):
        try:
            resultado = subprocess.run(
                ["ping", "-n", "1", "-w", "1200", ip],
                capture_output=True, text=True, timeout=3, creationflags=_SUBPROCESS_CREATIONFLAGS
            )
            conectado = resultado.returncode == 0
            estado = "Conectado" if conectado else "Sin respuesta (puede bloquear ping)"
            color = "#15803D" if conectado else "#B91C1C"
        except Exception as exc:
            estado, color = f"Error: {exc}", "#B91C1C"
        self.tabla.setItem(fila, 3, QTableWidgetItem(estado))
        self.tabla.item(fila, 3).setForeground(QColor(color))

    def probar_ip_seleccionada(self):
        fila = self.fila_seleccionada()
        if fila is None:
            QMessageBox.information(self, "Selecciona un equipo", "Selecciona un dispositivo de la lista.")
            return
        self.comprobar_ip(self.dispositivos_mostrados[fila]["ip"], fila)

    def probar_todas(self):
        for fila, dato in enumerate(self.dispositivos_mostrados):
            QApplication.processEvents()
            self.comprobar_ip(dato["ip"], fila)


class VentanaHorariosAsistencia(QDialog):
    """Edición centralizada de horarios de entrada y salida por turno."""
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Configuración de horarios de asistencia")
        self.setMinimumWidth(620)
        self.setStyleSheet("""
            QDialog { background:#F1F5F9; color:#172B4D; }
            QLabel { color:#172B4D; background:transparent; }
            QTimeEdit, QSpinBox { background:#FFFFFF; color:#172B4D; border:1px solid #94A3B8;
                border-radius:6px; padding:7px; selection-background-color:#BFDBFE; selection-color:#172B4D; }
            QPushButton { background:#2563EB; color:#FFFFFF; border:0; border-radius:7px; padding:9px 15px; font-weight:bold; }
            QPushButton:hover { background:#1D4ED8; }
        """)
        datos = cargar_horarios_asistencia(forzar=True)
        layout = QVBoxLayout(self)
        titulo = QLabel("HORARIOS DE ENTRADA Y SALIDA")
        titulo.setStyleSheet("font-size:20px;font-weight:bold;color:#14243A;")
        layout.addWidget(titulo)
        nota = QLabel("Los cambios se aplicarán a los registros nuevos y a la clasificación que muestra el sistema. No se borran ni modifican movimientos originales.")
        nota.setWordWrap(True)
        layout.addWidget(nota)
        self.controles = {}
        for clave, nombre in (("manana", "TURNO MAÑANA"), ("tarde", "TURNO TARDE")):
            grupo = QFrame()
            grupo.setStyleSheet("QFrame {background:#FFFFFF;border:1px solid #CBD5E1;border-radius:9px;}")
            form = QFormLayout(grupo)
            etiqueta = QLabel(nombre)
            etiqueta.setStyleSheet("font-weight:bold;color:#1D4ED8;border:0;")
            form.addRow(etiqueta)
            entrada = QTimeEdit()
            entrada.setDisplayFormat("hh:mm AP")
            entrada.setTime(QTime.fromString(datos[clave]["entrada"], "HH:mm"))
            salida = QTimeEdit()
            salida.setDisplayFormat("hh:mm AP")
            salida.setTime(QTime.fromString(datos[clave]["salida"], "HH:mm"))
            anticipacion = QSpinBox()
            anticipacion.setRange(0, 240)
            anticipacion.setSuffix(" minutos")
            anticipacion.setValue(int(datos[clave]["anticipacion"]))
            tolerancia = QSpinBox()
            tolerancia.setRange(0, 240)
            tolerancia.setSuffix(" minutos")
            tolerancia.setValue(int(datos[clave]["tolerancia"]))
            form.addRow("Hora de entrada:", entrada)
            form.addRow("Hora de salida:", salida)
            form.addRow("Anticipación permitida:", anticipacion)
            form.addRow("Tolerancia después de entrada:", tolerancia)
            layout.addWidget(grupo)
            self.controles[clave] = (entrada, salida, anticipacion, tolerancia)
        botones = QHBoxLayout()
        botones.addStretch()
        cancelar = QPushButton("CANCELAR")
        cancelar.setStyleSheet("background:#64748B;color:white;")
        cancelar.clicked.connect(self.reject)
        guardar = QPushButton("GUARDAR HORARIOS")
        guardar.clicked.connect(self.guardar)
        botones.addWidget(cancelar)
        botones.addWidget(guardar)
        layout.addLayout(botones)

    def guardar(self):
        datos = {}
        for clave, controles in self.controles.items():
            entrada, salida, anticipacion, tolerancia = controles
            datos[clave] = {
                "entrada": entrada.time().toString("HH:mm"),
                "salida": salida.time().toString("HH:mm"),
                "anticipacion": anticipacion.value(),
                "tolerancia": tolerancia.value(),
            }
            if _hora_a_minutos(datos[clave]["salida"]) <= _hora_a_minutos(datos[clave]["entrada"]):
                QMessageBox.warning(self, "Horario no válido", "La hora de salida debe ser posterior a la hora de entrada en cada turno.")
                return
        try:
            guardar_horarios_asistencia(datos)
            try:
                registrar_actividad("Mantenimiento", "Modificó los horarios de entrada y salida de los turnos")
            except Exception:
                pass
            QMessageBox.information(self, "Horarios guardados", "Los horarios se guardaron correctamente. Se compartirán con los equipos de esta sucursal.")
            self.accept()
        except Exception as exc:
            QMessageBox.critical(self, "No se pudieron guardar", f"No se guardaron los horarios.\n\n{exc}")


class VentanaMantenimiento(QMainWindow):

    def __init__(self, sesion_id=None):
        super().__init__()
        self.usuario = "Mantenimiento"
        self.sesion_id = sesion_id
        self.setWindowTitle("FRUTERÍA ANDRADE - Mantenimiento")
        self.setMinimumSize(860, 580)

        central = FondoConLogo()
        self.setCentralWidget(central)
        principal = QVBoxLayout(central)
        principal.setContentsMargins(0, 0, 0, 0)
        principal.setSpacing(0)

        encabezado = QFrame()
        encabezado.setFixedHeight(85)
        encabezado.setStyleSheet("background-color: #14243A;")
        header = QHBoxLayout(encabezado)
        header.setContentsMargins(30, 10, 30, 10)
        marca = QLabel("FRUTERÍA ANDRADE  |  PANEL DE MANTENIMIENTO")
        marca.setStyleSheet("color:white;font-size:21px;font-weight:bold;")
        boton_salir = QPushButton("↩  Cerrar sesión")
        estilo_boton_salir(boton_salir)
        boton_salir.clicked.connect(self.cerrar_sesion)
        self.indicador_red_mantenimiento = QLabel("● REVISANDO RED")
        self.indicador_red_mantenimiento.setStyleSheet(
            "color:#FDE68A;background:#263B55;border-radius:8px;padding:9px;font-weight:bold;"
        )
        header.addWidget(marca)
        header.addStretch()
        header.addWidget(self.indicador_red_mantenimiento)
        header.addWidget(boton_salir)
        principal.addWidget(encabezado)

        self.timer_red_mantenimiento = QTimer(self)
        self.timer_red_mantenimiento.timeout.connect(self.actualizar_estado_red_mantenimiento)
        self.timer_red_mantenimiento.start(2000)
        QTimer.singleShot(250, self.actualizar_estado_red_mantenimiento)

        # Los envíos automáticos se ejecutan exclusivamente en BASE.
        # El temporizador pertenece a QApplication y continúa activo aunque
        # Mantenimiento navegue a otros módulos o quede minimizado.
        global _TIMER_REPORTES_CORREO
        self.timer_reportes_correo = None
        if not es_terminal_checador():
            if _TIMER_REPORTES_CORREO is None:
                _TIMER_REPORTES_CORREO = QTimer(QApplication.instance())
                _TIMER_REPORTES_CORREO.timeout.connect(
                    self.procesar_horarios_envio_programados
                )
                _TIMER_REPORTES_CORREO.start(30 * 1000)
                QTimer.singleShot(5000, intentar_enviar_reportes_pendientes)
            self.timer_reportes_correo = _TIMER_REPORTES_CORREO

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet("QScrollArea { background: transparent; border: none; }")

        contenido = QWidget()
        contenido.setStyleSheet("background: transparent;")
        layout = QVBoxLayout(contenido)
        layout.setContentsMargins(36, 26, 36, 24)
        layout.setSpacing(12)

        titulo = QLabel("BIENVENIDO, INGENIERO DANIEL")
        titulo.setAlignment(Qt.AlignCenter)
        titulo.setStyleSheet("color:#2563EB;font-size:29px;font-weight:bold;")
        descripcion = QLabel("Administración general del sistema")
        descripcion.setAlignment(Qt.AlignCenter)
        descripcion.setStyleSheet("color:#64748B;font-size:15px;")
        layout.addWidget(titulo)
        layout.addWidget(descripcion)
        layout.addSpacing(12)

        grid = QGridLayout()
        grid.setSpacing(18)

        grid.addWidget(Tarjeta(
            "Base de datos", "Administra usuarios, contraseñas, turnos, empleados y reportes.",
            "▤", "#2563EB", "#DBEAFE", accion=self.abrir_base_datos
        ), 0, 0)
        grid.addWidget(Tarjeta(
            "Horarios de asistencia", "Modifica las horas de entrada, salida y tolerancias de los turnos.",
            "◷", "#0F766E", "#CCFBF1", accion=self.abrir_horarios_asistencia
        ), 3, 0)

        grid.addWidget(Tarjeta(
            "Cámaras", "Abre el sistema de videovigilancia y sus 32 canales.",
            "◉", "#16A34A", "#DCFCE7", accion=self.abrir_camaras
        ), 0, 1)

        grid.addWidget(Tarjeta(
            "Configurar cámaras del equipo",
            "Detecta las cámaras, visualiza el video y asigna una para asistencia y otra para escanear códigos.",
            "▣", "#0F766E", "#CCFBF1", accion=self.abrir_configuracion_camaras
        ), 3, 1)

        grid.addWidget(Tarjeta(
            "Inventario", "Acceso al módulo de inventario; lo desarrollaremos después.",
            "▣", "#D97706", "#FEF3C7", accion=self.abrir_inventario
        ), 1, 0)

        grid.addWidget(Tarjeta(
            "Ajustes generales", "Define permisos por usuario, V supervision, Reportes y Alarmas.",
            "⚙", "#7C3AED", "#EDE9FE", accion=self.abrir_ajustes_generales
        ), 1, 1)

        grid.addWidget(Tarjeta(
            "Configuración de RED",
            "Consulta las IP, los datos de red y comprueba los dispositivos conectados.",
            "⌁", "#0F766E", "#CCFBF1", accion=self.abrir_configuracion_red
        ), 2, 0)

        grid.addWidget(Tarjeta(
            "Correo y reportes automáticos",
            "Configura el correo y la frecuencia de envío de los reportes TXT de asistencia.",
            "✉", "#0F766E", "#CCFBF1", accion=self.abrir_configuracion_correo
        ), 2, 1)

        layout.addLayout(grid, 1)
        scroll.setWidget(contenido)
        principal.addWidget(scroll, 1)

    def actualizar_estado_red_mantenimiento(self):
        try:
            ruta = obtener_ruta_base() / "red_config.json"
            respuesta = enviar_heartbeat(ruta)
            total = int(respuesta.get("conectadas", 0))
            self.indicador_red_mantenimiento.setText(f"● EN RED · {total} EQUIPO(S)")
            self.indicador_red_mantenimiento.setStyleSheet(
                "color:#BBF7D0;background:#14532D;border-radius:8px;padding:9px;font-weight:bold;"
            )
        except Exception:
            self.indicador_red_mantenimiento.setText("● SIN CONEXIÓN AL SERVIDOR")
            self.indicador_red_mantenimiento.setStyleSheet(
                "color:#FECACA;background:#7F1D1D;border-radius:8px;padding:9px;font-weight:bold;"
            )

    def abrir_configuracion_correo(self):
        dialogo = VentanaConfigurarCorreo(self)
        if dialogo.exec():
            cfg = cargar_configuracion_correo()
            # El reloj de revisión permanece cada 30 segundos; las horas objetivo
            # se leen de la configuración actualizada en cada revisión.
            if self.timer_reportes_correo is not None:
                self.timer_reportes_correo.setInterval(30 * 1000)
                intentar_enviar_reportes_pendientes()

    @staticmethod
    def procesar_horarios_envio_programados():
        """Genera un reporte una sola vez por cada hora configurada en el día."""
        ahora = datetime.now().replace(second=0, microsecond=0)
        cfg = cargar_configuracion_correo()
        horarios = cfg.get("horarios_envio", ["08:00"])
        fecha_hoy = ahora.strftime("%Y-%m-%d")
        realizados = cfg.get("envios_programados_realizados", [])
        if cfg.get("envios_programados_fecha") != fecha_hoy:
            realizados = []
            cfg["envios_programados_fecha"] = fecha_hoy
            cfg["envios_programados_realizados"] = realizados
        hora_actual = ahora.strftime("%H:%M")
        vencidos = [h for h in horarios if h not in realizados and h <= hora_actual]
        for hora in sorted(vencidos):
            try:
                generar_reporte_asistencia(None, ahora.strftime("%Y-%m-%d %H:%M:%S"))
                realizados.append(hora)
                cfg["envios_programados_fecha"] = fecha_hoy
                cfg["envios_programados_realizados"] = realizados
                guardar_configuracion_correo(cfg, "")
                intentar_enviar_reportes_pendientes()
            except Exception as exc:
                try:
                    carpeta_datos = obtener_carpeta_datos()
                    _aplicar_proteccion_so(carpeta_datos, bloquear=False)
                    try:
                        (ruta_carpeta_reportes() / "error_generacion.txt").write_text(str(exc), encoding="utf-8")
                    finally:
                        asegurar_candado_carpeta()
                except Exception:
                    pass
                break

    def generar_y_encolar_reporte_automatico(self):
        ahora = datetime.now().replace(microsecond=0)
        try:
            generar_reporte_asistencia(None, ahora.strftime("%Y-%m-%d %H:%M:%S"))
            intentar_enviar_reportes_pendientes()
        except Exception as exc:
            try:
                carpeta_datos = obtener_carpeta_datos()
                _aplicar_proteccion_so(carpeta_datos, bloquear=False)
                try:
                    (ruta_carpeta_reportes() / "error_generacion.txt").write_text(str(exc), encoding="utf-8")
                finally:
                    asegurar_candado_carpeta()
            except Exception:
                pass

    def abrir_horarios_asistencia(self):
        registrar_actividad(self.usuario, "Abrió configuración de horarios de asistencia")
        dialogo = VentanaHorariosAsistencia(self)
        dialogo.exec()

    def abrir_base_datos(self):
        registrar_actividad(self.usuario, "Abrió administración de base de datos")
        abrir_ventana_exclusiva(VentanaAdministracion(self.sesion_id), maximizar=True)

    def abrir_configuracion_camaras(self):
        registrar_actividad(self.usuario, "Abrió la configuración de cámaras del equipo")
        dialogo = VentanaConfigurarCamaras(self)
        dialogo.exec()

    def abrir_camaras(self):
        registrar_actividad(self.usuario, "Ingresó al módulo de Cámaras")
        abrir_ventana_exclusiva(VentanaCamaras(self.usuario, self.sesion_id), maximizar=True)

    def abrir_inventario(self):
        registrar_actividad(self.usuario, "Ingresó al módulo de Inventario")
        dialogo = VentanaInventario(self.usuario, self)
        dialogo.exec()

    def abrir_ajustes_generales(self):
        registrar_actividad(self.usuario, "Abrió Ajustes generales de permisos de usuarios")
        abrir_ventana_exclusiva(VentanaAjustesGenerales(self.sesion_id), maximizar=True)

    def abrir_configuracion_red(self):
        try:
            registrar_actividad(self.usuario, "Abrió Configuración de RED")
        except ConnectionError:
            pass
        dialogo = VentanaConfiguracionRed(self)
        dialogo.exec()

    def cerrar_sesion(self):
        cerrar_sesion_bd(self.sesion_id, self.usuario)
        abrir_ventana_exclusiva(LoginWindow(), maximizar=False)

    def closeEvent(self, event):
        if hasattr(self, "timer_red_mantenimiento"):
            self.timer_red_mantenimiento.stop()
        # El temporizador global solo termina cuando se cierra QApplication.
        if not self.property("_cerrando_por_navegacion"):
            cerrar_sesion_bd(self.sesion_id, self.usuario)
            abrir_ventana_exclusiva(LoginWindow(), maximizar=False)
        event.accept()


# ==========================================
# VENTANA DE ADMINISTRACIÓN (UNA PESTAÑA POR PESTAÑA)
# ==========================================

class VentanaAdministracion(QMainWindow):
    def __init__(self, sesion_id=None):
        super().__init__()
        self.sesion_id = sesion_id
        self.setWindowTitle("FRUTERÍA ANDRADE - Administración de datos")
        self.setMinimumSize(860, 580)

        self.setStyleSheet("""
            QMainWindow, QDialog {
                background-color: #F1F5F9;
                color: #172B4D;
                font-family: Segoe UI;
                font-size: 12px;
            }
            QWidget {
                background-color: transparent;
                color: #172B4D;
                font-family: Segoe UI;
                font-size: 12px;
            }
            QLabel { color: #172B4D; background: transparent; }
            QPushButton { color: #FFFFFF; }

            QLineEdit, QComboBox, QSpinBox, QDateEdit, QTimeEdit {
                background-color: #FFFFFF;
                color: #172B4D;
                selection-background-color: #BFDBFE;
                selection-color: #172B4D;
                border: 1px solid #CBD5E1;
                border-radius: 7px;
                padding: 8px 10px;
            }
            QLineEdit:disabled, QComboBox:disabled {
                background-color: #E2E8F0;
                color: #64748B;
            }
            QPushButton, QDialogButtonBox QPushButton {
                background-color: #2563EB;
                color: #FFFFFF;
                border: none;
                border-radius: 7px;
                padding: 10px 14px;
                font-weight: bold;
            }
            QPushButton:hover, QDialogButtonBox QPushButton:hover {
                background-color: #1D4ED8; color: #FFFFFF;
            }
            QPushButton:pressed, QDialogButtonBox QPushButton:pressed {
                background-color: #1E40AF; color: #FFFFFF;
            }
            QPushButton:disabled { background-color: #CBD5E1; color: #64748B; }

            QTabWidget::pane {
                background-color: #FFFFFF;
                border: 1px solid #CBD5E1;
                border-radius: 8px;
                top: -1px;
            }
            QTabBar::tab {
                background-color: #DCE5F0;
                color: #334155;
                padding: 13px 22px;
                margin-right: 4px;
                border-top-left-radius: 7px;
                border-top-right-radius: 7px;
                font-weight: bold;
            }
            QTabBar::tab:selected {
                background-color: #14243A;
                color: #FFFFFF;
            }
            QTableWidget {
                background-color: #FFFFFF;
                alternate-background-color: #F8FAFC;
                color: #172B4D;
                gridline-color: #E2E8F0;
                border: 1px solid #CBD5E1;
                border-radius: 7px;
                selection-background-color: #DBEAFE;
                selection-color: #172B4D;
            }
            QTableWidget::item { color: #172B4D; padding: 5px; }
            QHeaderView::section {
                background-color: #14243A;
                color: #FFFFFF;
                padding: 10px 7px;
                border: none;
                font-weight: bold;
            }
            QScrollBar:vertical, QScrollBar:horizontal { background: #E2E8F0; }

            QMessageBox, QInputDialog {
                background-color: #FFFFFF;
                color: #172B4D;
            }
            QMessageBox QLabel, QInputDialog QLabel {
                color: #172B4D;
                background-color: transparent;
                font-size: 14px;
            }
            QMessageBox QPushButton, QInputDialog QPushButton {
                background-color: #2563EB;
                color: #FFFFFF;
                border: none;
                border-radius: 7px;
                min-width: 85px;
                min-height: 32px;
                padding: 6px 14px;
                font-size: 13px;
                font-weight: bold;
            }
            QMessageBox QPushButton:hover, QInputDialog QPushButton:hover {
                background-color: #1D4ED8;
                color: #FFFFFF;
            }
        """)

        central = FondoConLogo()
        self.setCentralWidget(central)
        layout = QVBoxLayout(central)
        layout.setContentsMargins(24, 20, 24, 20)

        encabezado = QHBoxLayout()
        titulo = QLabel("ADMINISTRACIÓN DE BASE DE DATOS")
        titulo.setStyleSheet("font-size:25px;font-weight:bold;color:#172B4D;")
        regresar = QPushButton("←  REGRESAR")
        regresar.setObjectName("btnRegresarAdmin")
        regresar.setCursor(Qt.PointingHandCursor)
        regresar.setMinimumSize(145, 44)
        regresar.setStyleSheet("""
            QPushButton#btnRegresarAdmin {
                background-color: #2563EB;
                color: #FFFFFF;
                border: none;
                border-radius: 8px;
                padding: 11px 16px;
                font-size: 13px;
                font-weight: bold;
            }
            QPushButton#btnRegresarAdmin:hover {
                background-color: #1D4ED8;
                color: #FFFFFF;
            }
            QPushButton#btnRegresarAdmin:pressed {
                background-color: #1E40AF;
                color: #FFFFFF;
            }
        """)
        regresar.clicked.connect(self.regresar)
        encabezado.addWidget(titulo)
        encabezado.addStretch()
        encabezado.addWidget(regresar)
        layout.addLayout(encabezado)

        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)
        self.tabs.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)

        self._tab_usuarios_scroll = self._envolver_en_scroll(QWidget())
        self._tab_empleados_scroll = self._envolver_en_scroll(QWidget())
        self._tab_reportes_scroll = self._envolver_en_scroll(QWidget())
        self._tab_asistencias_scroll = self._envolver_en_scroll(QWidget())
        self._tab_horarios_scroll = self._envolver_en_scroll(QWidget())

        self.tab_usuarios = self._tab_usuarios_scroll.widget()
        self.tab_empleados = self._tab_empleados_scroll.widget()
        self.tab_reportes = self._tab_reportes_scroll.widget()
        self.tab_asistencias = self._tab_asistencias_scroll.widget()
        self.tab_horarios = self._tab_horarios_scroll.widget()

        self.tabs.addTab(self._tab_usuarios_scroll, "USUARIOS Y CONTRASEÑAS")
        self.tabs.addTab(self._tab_empleados_scroll, "EMPLEADOS")
        self.tabs.addTab(self._tab_reportes_scroll, "REPORTES")
        self.tabs.addTab(self._tab_asistencias_scroll, "HISTORIAL DE ENTRADAS Y SALIDAS")
        self.tabs.addTab(self._tab_horarios_scroll, "HORARIOS")
        self.tabs.currentChanged.connect(self.registrar_pestana)
        layout.addWidget(self.tabs, 1)

        self._crear_tab_usuarios()
        self._crear_tab_empleados()
        self._crear_tab_reportes()
        self._crear_tab_historial_asistencias()
        self._crear_tab_horarios()

        self.tabs.setCurrentIndex(0)
        self._mostrar_solo_pestana_activa(0)

    def _envolver_en_scroll(self, widget_interno):
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setStyleSheet("QScrollArea { background: transparent; border: none; }")
        scroll.setWidget(widget_interno)
        return scroll

    def _mostrar_solo_pestana_activa(self, indice_activo):
        for i in range(self.tabs.count()):
            w = self.tabs.widget(i)
            if w is not None:
                w.setVisible(i == indice_activo)

    def regresar(self):
        abrir_ventana_exclusiva(VentanaMantenimiento(self.sesion_id), maximizar=True)

    def registrar_pestana(self, indice):
        self._mostrar_solo_pestana_activa(indice)
        secciones = {
            0: "Usuarios y contraseñas",
            1: "Administración de empleados",
            2: "Reportes de fallas",
            3: "Historial de entradas y salidas",
            4: "Configuración de horarios",
        }
        seccion = secciones.get(indice, "Administración")
        registrar_actividad("Mantenimiento", f"Consultó la sección: {seccion}")
        if indice == 2 and hasattr(self, "tabla_reportes"):
            self.cargar_tabla_reportes()
        if indice == 3 and hasattr(self, "tabla_historial_asistencias"):
            self.cargar_historial_asistencias()

    def _estilo_boton_admin(self, boton, variante="principal"):
        boton.setCursor(Qt.PointingHandCursor)
        boton.setMinimumHeight(42)
        boton.setStyleSheet("""
            QPushButton {
                background-color: #2563EB;
                color: #FFFFFF;
                border: none;
                border-radius: 8px;
                padding: 10px 16px;
                font-family: Segoe UI;
                font-size: 12px;
                font-weight: bold;
            }
            QPushButton:hover {
                background-color: #1D4ED8;
                color: #FFFFFF;
            }
            QPushButton:pressed {
                background-color: #1E40AF;
                color: #FFFFFF;
            }
            QPushButton:disabled {
                background-color: #CBD5E1;
                color: #64748B;
            }
        """)

    def _estilo_tabla(self, tabla):
        tabla.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        tabla.setEditTriggers(QAbstractItemView.NoEditTriggers)
        tabla.setSelectionBehavior(QAbstractItemView.SelectRows)
        tabla.setSelectionMode(QAbstractItemView.SingleSelection)
        tabla.verticalHeader().setVisible(False)
        tabla.setAlternatingRowColors(True)
        tabla.setShowGrid(False)
        tabla.setWordWrap(False)
        tabla.setMinimumHeight(170)
        tabla.setStyleSheet("""
            QTableWidget {
                background-color: #FFFFFF;
                alternate-background-color: #F8FAFC;
                color: #334155;
                border: 1px solid #CBD5E1;
                border-radius: 7px;
                gridline-color: #E2E8F0;
                selection-background-color: #DBEAFE;
                selection-color: #172B4D;
            }
            QHeaderView::section {
                background-color: #14243A;
                color: white;
                padding: 10px 7px;
                border: none;
                font-weight: bold;
            }
        """)

    def _crear_tab_usuarios(self):
        l = QVBoxLayout(self.tab_usuarios)
        l.setContentsMargins(18, 18, 18, 18)
        l.setSpacing(12)
        acciones = QHBoxLayout()
        self.tabla_usuarios = QTableWidget(0, 3)
        self.tabla_usuarios.setHorizontalHeaderLabels(["USUARIO", "ESTADO", "CONTRASEÑA (OCULTA)"])
        self._estilo_tabla(self.tabla_usuarios)
        btn_agregar_usuario = QPushButton("+ AGREGAR USUARIO")
        self._estilo_boton_admin(btn_agregar_usuario)
        btn_agregar_usuario.clicked.connect(self.agregar_usuario)
        btn_pass = QPushButton("MODIFICAR CONTRASEÑA")
        self._estilo_boton_admin(btn_pass)
        btn_pass.clicked.connect(self.modificar_password)
        btn_ver_pass = QPushButton("MOSTRAR CONTRASEÑA")
        self._estilo_boton_admin(btn_ver_pass)
        btn_ver_pass.clicked.connect(self.ver_password)
        btn_estado = QPushButton("ACTIVAR / DESACTIVAR")
        self._estilo_boton_admin(btn_estado)
        btn_estado.clicked.connect(self.cambiar_estado_usuario)
        acciones.addWidget(btn_agregar_usuario)
        acciones.addWidget(btn_pass)
        acciones.addWidget(btn_ver_pass)
        acciones.addWidget(btn_estado)
        l.addWidget(QLabel("Cuentas de acceso al sistema"))
        l.addWidget(self.tabla_usuarios, 1)
        l.addLayout(acciones)
        l.addWidget(QLabel("Historial de conexiones y secciones consultadas"))
        self.tabla_actividad = QTableWidget(0, 3)
        self.tabla_actividad.setHorizontalHeaderLabels(["USUARIO", "FECHA Y HORA", "ACTIVIDAD / SECCIÓN"])
        self._estilo_tabla(self.tabla_actividad)
        self.tabla_actividad.setSelectionMode(QAbstractItemView.ExtendedSelection)
        l.addWidget(self.tabla_actividad, 1)

        botones_historial = QHBoxLayout()
        btn_eliminar_seleccion = QPushButton("ELIMINAR SELECCIONADOS")
        self._estilo_boton_admin(btn_eliminar_seleccion)
        btn_eliminar_seleccion.clicked.connect(self.eliminar_actividad_seleccionada)
        btn_eliminar_todo = QPushButton("ELIMINAR TODO EL HISTORIAL")
        btn_eliminar_todo.setCursor(Qt.PointingHandCursor)
        btn_eliminar_todo.setMinimumHeight(42)
        btn_eliminar_todo.setStyleSheet("""
            QPushButton { background-color: #DC2626; color: white; border: none;
                border-radius: 8px; padding: 10px 16px; font-weight: bold; }
            QPushButton:hover { background-color: #B91C1C; }
        """)
        btn_eliminar_todo.clicked.connect(self.eliminar_toda_actividad)
        botones_historial.addWidget(btn_eliminar_seleccion)
        botones_historial.addWidget(btn_eliminar_todo)
        l.addLayout(botones_historial)
        self.cargar_usuarios()
        self.cargar_actividad()

    def agregar_usuario(self):
        dlg = QDialog(self)
        dlg.setWindowTitle("Agregar usuario")
        dlg.setMinimumWidth(400)
        dlg.setStyleSheet("""
            QDialog { background-color: #FFFFFF; color: #172B4D; }
            QLabel { color: #172B4D; background: transparent; font-weight: 600; }
            QLineEdit {
                background-color: #FFFFFF; color: #172B4D;
                border: 1px solid #CBD5E1; border-radius: 8px;
                padding: 9px 11px; min-height: 22px;
            }
            QLineEdit:focus { border: 1px solid #2563EB; }
        """)

        form = QFormLayout(dlg)
        form.setContentsMargins(22, 22, 22, 18)
        form.setSpacing(12)

        nombre = QLineEdit()
        nombre.setPlaceholderText("Escribe el nombre de usuario")
        password = QLineEdit()
        password.setPlaceholderText("Escribe una contraseña")
        password.setEchoMode(QLineEdit.Password)
        confirmar = QLineEdit()
        confirmar.setPlaceholderText("Repite la contraseña")
        confirmar.setEchoMode(QLineEdit.Password)

        form.addRow("Nombre de usuario:", nombre)
        form.addRow("Contraseña:", password)
        form.addRow("Confirmar contraseña:", confirmar)

        botones = QDialogButtonBox(QDialogButtonBox.Save | QDialogButtonBox.Cancel)
        for boton in botones.buttons():
            self._estilo_boton_admin(boton)
        botones.accepted.connect(dlg.accept)
        botones.rejected.connect(dlg.reject)
        form.addRow(botones)

        if dlg.exec() != QDialog.Accepted:
            return

        usuario = nombre.text().strip()
        clave = password.text()
        clave_confirmacion = confirmar.text()

        if not usuario or not clave or not clave_confirmacion:
            QMessageBox.warning(self, "Datos incompletos",
                                "Completa el nombre de usuario y los dos campos de contraseña.")
            return
        if clave != clave_confirmacion:
            QMessageBox.warning(self, "Contraseñas diferentes",
                                "Las contraseñas no coinciden. Inténtalo nuevamente.")
            return

        try:
            with conectar_bd() as c:
                c.execute(
                    """INSERT INTO usuarios
                       (nombre, password, activo, acceso_camaras, acceso_inventario,
                        acceso_base_datos, acceso_v_registro, acceso_v_supervision,
                        acceso_reportes, acceso_alarmas)
                       VALUES (?, ?, 1, 1, 1, 1, 1, 0, 0, 0)""",
                    (usuario, clave)
                )
        except sqlite3.IntegrityError:
            QMessageBox.warning(self, "Usuario existente",
                                "Ya existe una cuenta con ese nombre de usuario.")
            return

        registrar_actividad("Mantenimiento", f"Creó la cuenta de usuario: {usuario}")
        self.cargar_usuarios()
        QMessageBox.information(self, "Usuario agregado",
                                f"La cuenta '{usuario}' fue creada correctamente.")

    def cargar_usuarios(self):
        with conectar_bd() as c:
            rows = c.execute("SELECT id,nombre,activo FROM usuarios ORDER BY nombre").fetchall()
        self.tabla_usuarios.setRowCount(len(rows))
        for r, u in enumerate(rows):
            vals = [u["nombre"], "Activo" if u["activo"] else "Desactivado", "••••••••"]
            for col, val in enumerate(vals):
                it = QTableWidgetItem(val)
                it.setForeground(QColor("#172B4D"))
                it.setData(Qt.UserRole, u["id"])
                self.tabla_usuarios.setItem(r, col, it)

    def cargar_actividad(self):
        with conectar_bd() as c:
            rows = c.execute("SELECT id,usuario,fecha_hora,actividad FROM actividad_usuarios ORDER BY id DESC LIMIT 500").fetchall()
        self.tabla_actividad.setRowCount(len(rows))
        for r, row in enumerate(rows):
            for col, val in enumerate((row["usuario"], row["fecha_hora"], row["actividad"])):
                item = QTableWidgetItem(str(val))
                item.setForeground(QColor("#172B4D"))
                item.setData(Qt.UserRole, row["id"])
                self.tabla_actividad.setItem(r, col, item)

    def eliminar_actividad_seleccionada(self):
        if not solicitar_clave_maestra(self, "eliminar registros del historial"):
            return
        filas = sorted({indice.row() for indice in self.tabla_actividad.selectedIndexes()})
        if not filas:
            QMessageBox.information(self, "Selecciona registros",
                                    "Selecciona uno o varios registros que deseas eliminar.")
            return
        ids = []
        for fila in filas:
            item = self.tabla_actividad.item(fila, 0)
            if item:
                ids.append(item.data(Qt.UserRole))
        respuesta = QMessageBox.question(
            self, "Confirmar eliminación",
            f"¿Deseas eliminar los {len(ids)} registros seleccionados? Esta acción no se puede deshacer.",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No
        )
        if respuesta != QMessageBox.Yes:
            return
        with conectar_bd() as c:
            for actividad_id in ids:
                registro = c.execute(
                    "SELECT usuario,fecha_hora,actividad FROM actividad_usuarios WHERE id=?",
                    (actividad_id,)
                ).fetchone()
                if registro and registro["actividad"] == "Inicio de sesión":
                    c.execute("DELETE FROM sesiones WHERE usuario=? AND inicio=?",
                              (registro["usuario"], registro["fecha_hora"]))
                c.execute("DELETE FROM actividad_usuarios WHERE id=?", (actividad_id,))
        registrar_actividad("Mantenimiento", f"Eliminó {len(ids)} registros del historial")
        self.cargar_actividad()
        QMessageBox.information(self, "Historial actualizado", "Se eliminaron los registros seleccionados.")

    def eliminar_toda_actividad(self):
        if not solicitar_clave_maestra(self, "eliminar todo el historial"):
            return
        respuesta = QMessageBox.question(
            self, "Eliminar todo el historial",
            "¿Estás seguro de eliminar TODO el historial de conexiones y actividades? "
            "También se eliminarán los registros de sesiones. Esta acción no se puede deshacer.",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No
        )
        if respuesta != QMessageBox.Yes:
            return
        with conectar_bd() as c:
            c.execute("DELETE FROM actividad_usuarios")
            c.execute("DELETE FROM sesiones")
        registrar_actividad("Mantenimiento", "Eliminó todo el historial de conexiones y actividades")
        self.cargar_actividad()
        QMessageBox.information(self, "Historial eliminado", "Se eliminó todo el historial anterior.")

    def _usuario_seleccionado(self):
        fila = self.tabla_usuarios.currentRow()
        if fila < 0:
            QMessageBox.information(self, "Selecciona usuario", "Selecciona primero una cuenta.")
            return None
        return self.tabla_usuarios.item(fila, 0).data(Qt.UserRole)

    def ver_password(self):
        uid = self._usuario_seleccionado()
        if uid is None:
            return

        with conectar_bd() as c:
            usuario = c.execute(
                "SELECT nombre, password FROM usuarios WHERE id=?", (uid,)
            ).fetchone()

        if usuario is None:
            QMessageBox.warning(self, "Cuenta no encontrada", "No se encontró la cuenta seleccionada.")
            return

        QMessageBox.information(
            self,
            "Contraseña de usuario",
            f"Usuario: {usuario['nombre']}\nContraseña: {usuario['password']}"
        )
        registrar_actividad("Mantenimiento", f"Consultó la contraseña de la cuenta {usuario['nombre']}")

    def modificar_password(self):
        uid = self._usuario_seleccionado()
        if uid is None:
            return
        nueva, ok = QInputDialog.getText(self, "Cambiar contraseña", "Nueva contraseña:", QLineEdit.Password)
        if not ok:
            return
        if not nueva.strip():
            QMessageBox.warning(self, "Dato inválido", "La contraseña no puede quedar vacía.")
            return
        with conectar_bd() as c:
            c.execute("UPDATE usuarios SET password=? WHERE id=?", (nueva.strip(), uid))
        registrar_actividad("Mantenimiento", "Modificó una contraseña de usuario")
        QMessageBox.information(self, "Actualizado", "La contraseña fue modificada.")
        self.cargar_usuarios()

    def cambiar_estado_usuario(self):
        uid = self._usuario_seleccionado()
        if uid is None:
            return
        with conectar_bd() as c:
            row = c.execute("SELECT nombre,activo FROM usuarios WHERE id=?", (uid,)).fetchone()
            if row["nombre"] == "Mantenimiento":
                QMessageBox.warning(self, "Acción no permitida", "La cuenta de mantenimiento no se puede desactivar desde aquí.")
                return
            c.execute("UPDATE usuarios SET activo=? WHERE id=?", (0 if row["activo"] else 1, uid))
        sincronizar_documentos_txt()
        self.cargar_usuarios()

    def _crear_tab_empleados(self):
        l = QVBoxLayout(self.tab_empleados)
        l.setContentsMargins(18, 18, 18, 18)
        l.setSpacing(12)
        barra = QHBoxLayout()
        self.buscar_empleado = QLineEdit()
        self.buscar_empleado.setPlaceholderText("Buscar empleado por nombre, puesto, turno o cuenta clave...")
        self.buscar_empleado.textChanged.connect(self.cargar_tabla_empleados)
        btn_agregar = QPushButton("+ AGREGAR EMPLEADO")
        self._estilo_boton_admin(btn_agregar)
        btn_agregar.clicked.connect(self.agregar_empleado)
        btn_editar = QPushButton("MODIFICAR DATOS")
        self._estilo_boton_admin(btn_editar)
        btn_editar.clicked.connect(self.editar_empleado)
        btn_estado = QPushButton("ACTIVAR / DESACTIVAR")
        self._estilo_boton_admin(btn_estado)
        btn_estado.clicked.connect(self.estado_empleado)
        btn_eliminar = QPushButton("ELIMINAR EMPLEADO")
        btn_eliminar.setCursor(Qt.PointingHandCursor)
        btn_eliminar.setMinimumHeight(42)
        btn_eliminar.setStyleSheet("""
            QPushButton { background-color: #DC2626; color: white; border: none;
                border-radius: 8px; padding: 10px 16px; font-weight: bold; }
            QPushButton:hover { background-color: #B91C1C; color: white; }
            QPushButton:pressed { background-color: #991B1B; color: white; }
        """)
        btn_eliminar.clicked.connect(self.eliminar_empleado)
        btn_expediente = QPushButton("VER EXPEDIENTE")
        self._estilo_boton_admin(btn_expediente)
        btn_expediente.clicked.connect(self.ver_expediente_empleado)
        barra.addWidget(self.buscar_empleado, 1)
        barra.addWidget(btn_agregar)
        barra.addWidget(btn_editar)
        barra.addWidget(btn_estado)
        barra.addWidget(btn_eliminar)
        barra.addWidget(btn_expediente)
        self.tabla_empleados = QTableWidget(0, 7)
        self.tabla_empleados.setHorizontalHeaderLabels([
            "NOMBRE", "PUESTO", "TURNO", "CUENTA CLAVE", "ESTADO",
            "FECHA REGISTRO", "FECHA DE BAJA / INACTIVIDAD"
        ])
        self._estilo_tabla(self.tabla_empleados)
        self.tabla_empleados.cellDoubleClicked.connect(
            lambda fila, columna: self.ver_expediente_empleado()
        )
        l.addLayout(barra)
        l.addWidget(self.tabla_empleados, 1)
        self.cargar_tabla_empleados()

    def _crear_tab_horarios(self):
        layout = QVBoxLayout(self.tab_horarios)
        layout.setContentsMargins(24, 22, 24, 22)
        titulo = QLabel("CONFIGURACIÓN DE HORARIOS")
        titulo.setStyleSheet("font-size:21px;font-weight:bold;color:#172B4D;")
        descripcion = QLabel("Ajusta las horas de entrada y salida de los turnos Mañana y Tarde, además de la anticipación y tolerancia para retardos.")
        descripcion.setWordWrap(True)
        layout.addWidget(titulo)
        layout.addWidget(descripcion)
        boton = QPushButton("MODIFICAR HORARIOS DE ENTRADA Y SALIDA")
        boton.setMinimumHeight(48)
        boton.clicked.connect(self.abrir_editor_horarios)
        layout.addWidget(boton)
        self.resumen_horarios = QLabel("")
        self.resumen_horarios.setStyleSheet("background:#FFFFFF;color:#172B4D;border:1px solid #CBD5E1;border-radius:8px;padding:16px;font-size:14px;")
        self.resumen_horarios.setWordWrap(True)
        layout.addWidget(self.resumen_horarios)
        layout.addStretch()
        self.actualizar_resumen_horarios()

    def actualizar_resumen_horarios(self):
        datos = cargar_horarios_asistencia(forzar=True)
        m, t = datos["manana"], datos["tarde"]
        self.resumen_horarios.setText(
            f"TURNO MAÑANA\nEntrada: {m['entrada']}  |  Salida: {m['salida']}\n"
            f"Anticipación: {m['anticipacion']} min  |  Tolerancia: {m['tolerancia']} min\n\n"
            f"TURNO TARDE\nEntrada: {t['entrada']}  |  Salida: {t['salida']}\n"
            f"Anticipación: {t['anticipacion']} min  |  Tolerancia: {t['tolerancia']} min"
        )

    def abrir_editor_horarios(self):
        dialogo = VentanaHorariosAsistencia(self)
        if dialogo.exec():
            self.actualizar_resumen_horarios()

    def _crear_tab_historial_asistencias(self):
        l = QVBoxLayout(self.tab_asistencias)
        l.setContentsMargins(18, 18, 18, 18)
        l.setSpacing(12)

        encabezado = QHBoxLayout()
        titulo = QLabel("Historial completo de entradas y salidas")
        titulo.setStyleSheet("font-size:15px;font-weight:bold;color:#172B4D;")
        self.lbl_total_historial = QLabel("0 MOVIMIENTOS")
        self.lbl_total_historial.setStyleSheet(
            "color:#2563EB;background:#DBEAFE;border-radius:7px;padding:7px 12px;font-weight:bold;"
        )
        encabezado.addWidget(titulo)
        encabezado.addStretch()
        encabezado.addWidget(self.lbl_total_historial)
        l.addLayout(encabezado)

        nota = QLabel(
            "Consulta los movimientos registrados por cámara o cuenta clave. "
            "Para eliminar un movimiento, selecciónalo en la tabla."
        )
        nota.setWordWrap(True)
        nota.setStyleSheet("color:#64748B;font-size:12px;")
        l.addWidget(nota)

        self.tabla_historial_asistencias = QTableWidget(0, 7)
        self.tabla_historial_asistencias.setHorizontalHeaderLabels([
            "ID", "FECHA Y HORA", "EMPLEADO", "PUESTO", "TURNO", "MOVIMIENTO", "ORIGEN"
        ])
        self._estilo_tabla(self.tabla_historial_asistencias)
        self.tabla_historial_asistencias.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.tabla_historial_asistencias.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.tabla_historial_asistencias.setEditTriggers(QAbstractItemView.NoEditTriggers)
        l.addWidget(self.tabla_historial_asistencias, 1)

        botones = QHBoxLayout()
        btn_actualizar = QPushButton("↻  ACTUALIZAR")
        self._estilo_boton_admin(btn_actualizar)
        btn_actualizar.clicked.connect(self.cargar_historial_asistencias)

        btn_eliminar = QPushButton("ELIMINAR MOVIMIENTOS SELECCIONADOS")
        btn_eliminar.setCursor(Qt.PointingHandCursor)
        btn_eliminar.setMinimumHeight(42)
        btn_eliminar.setStyleSheet("""
            QPushButton { background:#DC2626;color:white;border:0;border-radius:8px;
                padding:10px 16px;font-weight:bold; }
            QPushButton:hover { background:#B91C1C; }
        """)
        btn_eliminar.clicked.connect(self.eliminar_asistencias_seleccionadas)
        botones.addWidget(btn_actualizar)
        botones.addStretch()
        botones.addWidget(btn_eliminar)
        l.addLayout(botones)
        self.cargar_historial_asistencias()

    def cargar_historial_asistencias(self):
        if not hasattr(self, "tabla_historial_asistencias"):
            return
        with conectar_bd() as c:
            rows = c.execute("""
                SELECT a.id, a.fecha_hora, e.nombre, e.puesto, e.turno,
                       a.tipo, COALESCE(a.origen, '—') AS origen
                FROM asistencias a
                INNER JOIN empleados e ON e.id = a.empleado_id
                ORDER BY a.id DESC
            """).fetchall()

        tabla = self.tabla_historial_asistencias
        tabla.setRowCount(len(rows))
        self.lbl_total_historial.setText(f"{len(rows)} MOVIMIENTOS")
        for fila, row in enumerate(rows):
            valores = [row["id"], row["fecha_hora"], row["nombre"], row["puesto"],
                       row["turno"], row["tipo"], row["origen"]]
            for col, valor in enumerate(valores):
                item = QTableWidgetItem(str(valor))
                item.setData(Qt.UserRole, row["id"])
                if col in (0, 1, 4, 5):
                    item.setTextAlignment(Qt.AlignCenter)
                if col == 5:
                    item.setForeground(QColor("#15803D" if row["tipo"] == "ENTRADA" else "#2563EB"))
                tabla.setItem(fila, col, item)

    def eliminar_asistencias_seleccionadas(self):
        filas = sorted({indice.row() for indice in self.tabla_historial_asistencias.selectedIndexes()})
        if not filas:
            QMessageBox.information(
                self, "Selecciona movimientos",
                "Selecciona uno o varios movimientos de la tabla que deseas eliminar."
            )
            return

        ids = []
        for fila in filas:
            item = self.tabla_historial_asistencias.item(fila, 0)
            if item:
                ids.append(item.data(Qt.UserRole))
        if not ids:
            return

        if not solicitar_clave_maestra(self, "eliminar registros de entradas y salidas"):
            return

        respuesta = QMessageBox.question(
            self, "Confirmar eliminación",
            f"¿Deseas eliminar {len(ids)} movimiento(s) seleccionado(s) del historial de asistencia?\n\n"
            "Esta acción no se puede deshacer.",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No
        )
        if respuesta != QMessageBox.Yes:
            return

        with conectar_bd() as c:
            placeholders = ",".join("?" for _ in ids)
            c.execute(f"DELETE FROM asistencias WHERE id IN ({placeholders})", ids)

        registrar_actividad("Mantenimiento", f"Eliminó {len(ids)} movimiento(s) del historial de asistencia")
        sincronizar_documentos_txt()
        self.cargar_historial_asistencias()
        QMessageBox.information(
            self, "Historial actualizado",
            f"Se eliminaron {len(ids)} movimiento(s) correctamente."
        )

    def _crear_tab_reportes(self):
        l = QVBoxLayout(self.tab_reportes)
        l.setContentsMargins(18, 18, 18, 18)
        l.setSpacing(12)

        encabezado_rep = QHBoxLayout()
        lbl_titulo = QLabel("Reportes de fallas generados")
        lbl_titulo.setStyleSheet("font-size: 15px; font-weight: bold; color: #172B4D;")
        self.lbl_resumen_reportes = QLabel()
        self.lbl_resumen_reportes.setStyleSheet(
            "color: #2563EB; background-color: #DBEAFE; border-radius: 7px; "
            "padding: 6px 12px; font-weight: bold;"
        )
        encabezado_rep.addWidget(lbl_titulo)
        encabezado_rep.addStretch()
        encabezado_rep.addWidget(self.lbl_resumen_reportes)
        l.addLayout(encabezado_rep)

        self.tabla_reportes = QTableWidget(0, 6)
        self.tabla_reportes.setHorizontalHeaderLabels([
            "ID", "FECHA GENERACIÓN", "REPORTADO POR",
            "DESCRIPCIÓN", "ESTADO", "FECHA RESOLUCIÓN"
        ])
        self._estilo_tabla(self.tabla_reportes)
        self.tabla_reportes.cellDoubleClicked.connect(
            lambda fila, col: self.ver_reporte_seleccionado()
        )
        l.addWidget(self.tabla_reportes, 1)

        botones_rep = QHBoxLayout()
        botones_rep.setSpacing(12)

        btn_ver = QPushButton("VER REPORTE")
        self._estilo_boton_admin(btn_ver)
        btn_ver.clicked.connect(self.ver_reporte_seleccionado)

        btn_resuelto = QPushButton("REPORTE RESUELTO")
        btn_resuelto.setCursor(Qt.PointingHandCursor)
        btn_resuelto.setMinimumHeight(42)
        btn_resuelto.setStyleSheet("""
            QPushButton {
                background-color: #16A34A;
                color: #FFFFFF;
                border: none;
                border-radius: 8px;
                padding: 10px 16px;
                font-weight: bold;
            }
            QPushButton:hover {
                background-color: #15803D;
            }
        """)
        btn_resuelto.clicked.connect(self.marcar_resuelto_seleccionado)

        btn_eliminar = QPushButton("ELIMINAR REPORTE")
        btn_eliminar.setCursor(Qt.PointingHandCursor)
        btn_eliminar.setMinimumHeight(42)
        btn_eliminar.setStyleSheet("""
            QPushButton {
                background-color: #DC2626;
                color: #FFFFFF;
                border: none;
                border-radius: 8px;
                padding: 10px 16px;
                font-weight: bold;
            }
            QPushButton:hover {
                background-color: #B91C1C;
            }
        """)
        btn_eliminar.clicked.connect(self.eliminar_reporte_seleccionado)

        botones_rep.addWidget(btn_ver)
        botones_rep.addWidget(btn_resuelto)
        botones_rep.addStretch()
        botones_rep.addWidget(btn_eliminar)
        l.addLayout(botones_rep)

        self.cargar_tabla_reportes()

    def _reporte_id_seleccionado(self):
        fila = self.tabla_reportes.currentRow()
        if fila < 0:
            QMessageBox.information(
                self, "Selecciona un reporte",
                "Selecciona primero un reporte de la tabla."
            )
            return None
        item = self.tabla_reportes.item(fila, 0)
        return item.data(Qt.UserRole) if item else None

    def cargar_tabla_reportes(self):
        reportes = obtener_reportes_fallas()
        pendientes = sum(1 for r in reportes if (r["estado"] or "Pendiente") != "Resuelto")
        self.lbl_resumen_reportes.setText(
            f"{len(reportes)} REPORTES  ({pendientes} PENDIENTES)"
        )
        self.tabla_reportes.setRowCount(len(reportes))
        for fila, rep in enumerate(reportes):
            estado_txt = rep["estado"] or "Pendiente"
            fecha_res_txt = rep["fecha_resolucion"] or "—"
            valores = [
                str(rep["id"]),
                rep["fecha_generacion"],
                rep["reportado_por"] or "No especificado",
                rep["descripcion"],
                estado_txt,
                fecha_res_txt,
            ]
            for col, val in enumerate(valores):
                item = QTableWidgetItem(str(val))
                item.setData(Qt.UserRole, rep["id"])
                if col in (0, 1, 4, 5):
                    item.setTextAlignment(Qt.AlignCenter)
                if col == 4:
                    if estado_txt == "Resuelto":
                        item.setForeground(QColor("#15803D"))
                    else:
                        item.setForeground(QColor("#B45309"))
                else:
                    item.setForeground(QColor("#172B4D"))
                self.tabla_reportes.setItem(fila, col, item)

    def ver_reporte_seleccionado(self):
        rep_id = self._reporte_id_seleccionado()
        if rep_id is None:
            return
        rep = obtener_reporte_por_id(rep_id)
        if rep is None:
            QMessageBox.warning(self, "No encontrado", "El reporte ya no existe.")
            self.cargar_tabla_reportes()
            return

        dlg = QDialog(self)
        dlg.setWindowTitle(f"Detalle del Reporte #{rep['id']}")
        dlg.setMinimumSize(540, 380)
        dlg.setStyleSheet("""
            QDialog { background-color: #F1F5F9; color: #172B4D; }
            QFrame#cajaDetalle {
                background-color: #FFFFFF;
                border: 1px solid #CBD5E1;
                border-radius: 12px;
            }
            QLabel { color: #172B4D; }
            QTextEdit {
                background-color: #F8FAFC;
                color: #172B4D;
                border: 1px solid #CBD5E1;
                border-radius: 8px;
                padding: 10px;
                font-size: 13px;
            }
        """)
        lay = QVBoxLayout(dlg)
        lay.setContentsMargins(20, 20, 20, 20)
        caja = QFrame()
        caja.setObjectName("cajaDetalle")
        c_lay = QVBoxLayout(caja)
        c_lay.setContentsMargins(20, 18, 20, 18)
        c_lay.setSpacing(8)

        estado_txt = rep["estado"] or "Pendiente"
        fecha_res_txt = rep["fecha_resolucion"] or "—"
        archivo_txt = rep["archivo_generado"] or "—"

        c_lay.addWidget(QLabel(f"<b>Reporte #:</b> {rep['id']}"))
        c_lay.addWidget(QLabel(f"<b>Fecha de generación:</b> {rep['fecha_generacion']}"))
        c_lay.addWidget(QLabel(f"<b>Reportado por:</b> {rep['reportado_por'] or 'No especificado'}"))
        c_lay.addWidget(QLabel(f"<b>Estado:</b> {estado_txt}"))
        c_lay.addWidget(QLabel(f"<b>Fecha de resolución:</b> {fecha_res_txt}"))
        c_lay.addWidget(QLabel(f"<b>Archivo consolidado:</b> {archivo_txt}"))
        c_lay.addWidget(QLabel("<b>Descripción del problema:</b>"))

        visor = QTextEdit()
        visor.setReadOnly(True)
        visor.setPlainText(rep["descripcion"])
        c_lay.addWidget(visor, 1)

        btn_cerrar = QPushButton("CERRAR")
        self._estilo_boton_admin(btn_cerrar)
        btn_cerrar.clicked.connect(dlg.accept)
        c_lay.addWidget(btn_cerrar, alignment=Qt.AlignRight)

        lay.addWidget(caja)
        registrar_actividad("Mantenimiento", f"Consultó el reporte de falla #{rep['id']}")
        dlg.exec()

    def marcar_resuelto_seleccionado(self):
        rep_id = self._reporte_id_seleccionado()
        if rep_id is None:
            return
        rep = obtener_reporte_por_id(rep_id)
        if rep is None:
            QMessageBox.warning(self, "No encontrado", "El reporte ya no existe.")
            self.cargar_tabla_reportes()
            return
        if (rep["estado"] or "Pendiente") == "Resuelto":
            QMessageBox.information(
                self, "Ya resuelto",
                f"El reporte #{rep_id} ya estaba marcado como resuelto."
            )
            return

        fecha_res = marcar_reporte_resuelto(rep_id)
        registrar_actividad("Mantenimiento", f"Marcó como resuelto el reporte de falla #{rep_id}")
        self.cargar_tabla_reportes()
        QMessageBox.information(
            self, "Reporte resuelto",
            f"El reporte #{rep_id} quedó marcado como RESUELTO.\n"
            f"Fecha de resolución: {fecha_res}"
        )

    def eliminar_reporte_seleccionado(self):
        rep_id = self._reporte_id_seleccionado()
        if rep_id is None:
            return
        rep = obtener_reporte_por_id(rep_id)
        if rep is None:
            QMessageBox.warning(self, "No encontrado", "El reporte ya no existe.")
            self.cargar_tabla_reportes()
            return

        if not solicitar_clave_maestra(self, f"eliminar el reporte #{rep_id}"):
            return

        confirmacion = QMessageBox.question(
            self, "Eliminar reporte",
            f"¿Deseas eliminar el reporte #{rep_id} generado el {rep['fecha_generacion']}?\n"
            "Esta acción no se puede deshacer.",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No
        )
        if confirmacion != QMessageBox.Yes:
            return

        eliminar_reporte_bd(rep_id)
        registrar_actividad("Mantenimiento", f"Eliminó el reporte de falla #{rep_id}")
        self.cargar_tabla_reportes()
        QMessageBox.information(self, "Reporte eliminado", f"El reporte #{rep_id} fue eliminado.")

    def cargar_tabla_empleados(self):
        rows = obtener_empleados(self.buscar_empleado.text(), incluir_inactivos=True)
        self.tabla_empleados.setRowCount(len(rows))
        for r, emp in enumerate(rows):
            vals = [
                emp["nombre"], emp["puesto"], emp["turno"], emp["cuenta_clave"],
                emp["estado"], emp["fecha_registro"], emp["fecha_baja"] or "—"
            ]
            for col, val in enumerate(vals):
                it = QTableWidgetItem(str(val))
                it.setForeground(QColor("#172B4D"))
                it.setData(Qt.UserRole, emp["id"])
                self.tabla_empleados.setItem(r, col, it)

    def ver_expediente_empleado(self):
        eid = self._empleado_id()
        if eid is None:
            return

        empleado = obtener_empleado(eid)
        if empleado is None:
            QMessageBox.warning(
                self, "Empleado no encontrado",
                "No fue posible cargar el expediente del empleado seleccionado."
            )
            self.cargar_tabla_empleados()
            return

        registrar_actividad(
            getattr(self, "usuario_autorizado", "Mantenimiento"),
            f"Consultó expediente del empleado: {empleado['nombre']}"
        )
        ventana = VentanaPersona(eid, self)
        ventana.usuario_actual = getattr(self, "usuario_autorizado", "Mantenimiento")
        ventana.aplicar_permisos_correccion()
        ventana.showMaximized()
        ventana.exec()

    def _empleado_id(self):
        fila = self.tabla_empleados.currentRow()
        if fila < 0:
            QMessageBox.information(self, "Selecciona empleado", "Selecciona primero un empleado.")
            return None
        return self.tabla_empleados.item(fila, 0).data(Qt.UserRole)

    def _dialogo_empleado(self, empleado=None):
        dlg = QDialog(self)
        dlg.setWindowTitle("Modificar empleado" if empleado else "Agregar empleado")
        dlg.setMinimumWidth(430)
        dlg.setStyleSheet("""
            QDialog { background-color: #F1F5F9; color: #172B4D; }
            QLabel { color: #172B4D; background: transparent; font-weight: 600; }
            QLineEdit, QComboBox {
                background-color: #FFFFFF; color: #172B4D;
                border: 1px solid #CBD5E1; border-radius: 8px;
                padding: 9px 11px; min-height: 22px;
                selection-background-color: #BFDBFE;
                selection-color: #172B4D;
            }
            QLineEdit:focus, QComboBox:focus { border: 1px solid #2563EB; }
        """)
        form = QFormLayout(dlg)
        form.setContentsMargins(22, 22, 22, 18)
        form.setSpacing(12)
        nombre = QLineEdit(empleado["nombre"] if empleado else "")
        puesto = QLineEdit(empleado["puesto"] if empleado else "")
        turno = QComboBox()
        turno.addItems(list(TURNOS_VALIDOS))
        turno_actual = (empleado["turno"] if empleado else "Mañana")
        idx_t = turno.findText(turno_actual)
        if idx_t >= 0:
            turno.setCurrentIndex(idx_t)

        clave_inicial = empleado["cuenta_clave"] if empleado else generar_cuenta_clave_unica()
        cuenta_clave = QLineEdit(clave_inicial)

        foto_actual = empleado["foto_rosto"] if empleado and "foto_rosto" in empleado.keys() else None
        foto_seleccionada = {"ruta": None}
        vista_foto = QLabel("Fotografía facial no seleccionada" if not foto_actual else "Fotografía facial registrada")
        vista_foto.setAlignment(Qt.AlignCenter)
        vista_foto.setMinimumHeight(110)
        vista_foto.setStyleSheet("background:#E2E8F0;color:#334155;border-radius:8px;padding:8px;")
        if foto_actual and Path(foto_actual).is_file():
            vista_foto.setPixmap(QPixmap(foto_actual).scaled(150, 110, Qt.KeepAspectRatio, Qt.SmoothTransformation))

        def seleccionar_foto():
            ruta, _ = QFileDialog.getOpenFileName(
                dlg, "Seleccionar fotografía del empleado", "",
                "Imágenes (*.png *.jpg *.jpeg *.bmp *.webp)"
            )
            if ruta:
                foto_seleccionada["ruta"] = ruta
                vista_foto.setPixmap(QPixmap(ruta).scaled(150, 110, Qt.KeepAspectRatio, Qt.SmoothTransformation))
                vista_foto.setText("")

        btn_foto = QPushButton("Agregar / cambiar fotografía y registrar rostro")
        btn_foto.clicked.connect(seleccionar_foto)

        form.addRow("Nombre:", nombre)
        form.addRow("Puesto:", puesto)
        form.addRow("Turno:", turno)
        form.addRow("Cuenta clave:", cuenta_clave)
        form.addRow("Foto del rostro:", vista_foto)
        form.addRow("", btn_foto)
        botones = QDialogButtonBox(QDialogButtonBox.Save | QDialogButtonBox.Cancel)
        for boton_dialogo in botones.buttons():
            self._estilo_boton_admin(boton_dialogo)
        botones.accepted.connect(dlg.accept)
        botones.rejected.connect(dlg.reject)
        form.addRow(botones)
        if dlg.exec() != QDialog.Accepted:
            return
        datos = (
            nombre.text().strip(),
            puesto.text().strip(),
            turno.currentText().strip(),
            cuenta_clave.text().strip()
        )
        if not all(datos):
            QMessageBox.warning(self, "Datos incompletos", "Completa nombre, puesto, turno y cuenta clave.")
            return
        try:
            with conectar_bd() as c:
                if empleado:
                    c.execute(
                        "UPDATE empleados SET nombre=?, puesto=?, turno=?, codigo_qr=? WHERE id=?",
                        (*datos, empleado["id"])
                    )
                    empleado_id_guardado = empleado["id"]
                else:
                    cur = c.execute(
                        "INSERT INTO empleados (nombre, puesto, turno, codigo_qr, estado, fecha_registro) VALUES (?, ?, ?, ?, 'Activo', ?)",
                        (*datos, datetime.now().strftime("%Y-%m-%d"))
                    )
                    empleado_id_guardado = cur.lastrowid

                if foto_seleccionada["ruta"]:
                    if cv2 is None or face_recognition is None:
                        raise RuntimeError(
                            "Para registrar una cara instala opencv-python y face_recognition."
                        )
                    imagen_cv = cv2.imread(foto_seleccionada["ruta"])
                    if imagen_cv is None:
                        raise RuntimeError("No fue posible leer la fotografía seleccionada.")
                    imagen_rgb = cv2.cvtColor(imagen_cv, cv2.COLOR_BGR2RGB)
                    codificaciones = face_recognition.face_encodings(imagen_rgb)
                    if not codificaciones:
                        raise RuntimeError(
                            "No se detectó un rostro en la fotografía. Selecciona una imagen clara de frente."
                        )
                    carpeta_rostros = obtener_carpeta_datos() / "rostros"
                    carpeta_rostros.mkdir(parents=True, exist_ok=True)
                    extension = Path(foto_seleccionada["ruta"]).suffix.lower() or ".jpg"
                    destino_foto = carpeta_rostros / f"empleado_{empleado_id_guardado}{extension}"
                    shutil.copy2(foto_seleccionada["ruta"], destino_foto)
                    descriptor_json = json.dumps(codificaciones[0].tolist())
                    c.execute(
                        "UPDATE empleados SET foto_rosto=?, face_encoding=? WHERE id=?",
                        (str(destino_foto), descriptor_json, empleado_id_guardado)
                    )
        except sqlite3.IntegrityError:
            QMessageBox.warning(self, "Cuenta clave duplicada", "Esa cuenta clave ya está asignada a otra persona.")
            return
        except RuntimeError as exc:
            QMessageBox.warning(self, "No se pudo registrar el rostro", str(exc))
            return
        sincronizar_documentos_txt()
        self.cargar_tabla_empleados()
        registrar_actividad(
            getattr(self, "usuario_autorizado", "Mantenimiento"),
            "Agregó o modificó los datos de un empleado"
        )

    def agregar_empleado(self):
        self._dialogo_empleado()

    def editar_empleado(self):
        eid = self._empleado_id()
        if eid is None:
            return
        self._dialogo_empleado(obtener_empleado(eid))

    def eliminar_empleado(self):
        eid = self._empleado_id()
        if eid is None:
            return

        if not solicitar_clave_maestra(self, "eliminar permanentemente a un empleado"):
            return

        with conectar_bd() as c:
            empleado = c.execute(
                "SELECT nombre FROM empleados WHERE id=?", (eid,)
            ).fetchone()
            if empleado is None:
                QMessageBox.warning(self, "No encontrado",
                                    "No se encontró el empleado seleccionado.")
                return

            total_asistencias = c.execute(
                "SELECT COUNT(*) FROM asistencias WHERE empleado_id=?", (eid,)
            ).fetchone()[0]

        respuesta = QMessageBox.question(
            self,
            "Confirmar eliminación de empleado",
            f"¿Deseas eliminar permanentemente a {empleado['nombre']}?\n\n"
            f"También se eliminarán sus {total_asistencias} registros de asistencia. "
            "Esta acción no se puede deshacer.",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No
        )
        if respuesta != QMessageBox.Yes:
            return

        with conectar_bd() as c:
            c.execute("DELETE FROM asistencias WHERE empleado_id=?", (eid,))
            c.execute("DELETE FROM alarmas WHERE empleado_id=?", (eid,))
            c.execute("DELETE FROM ajustes_asistencia WHERE empleado_id=?", (eid,))
            c.execute("DELETE FROM historial_ajustes_asistencia WHERE empleado_id=?", (eid,))
            c.execute("DELETE FROM empleados WHERE id=?", (eid,))

        sincronizar_documentos_txt()
        registrar_actividad(
            getattr(self, "usuario_autorizado", "Mantenimiento"),
            f"Eliminó al empleado {empleado['nombre']} y sus registros de asistencia"
        )
        self.cargar_tabla_empleados()
        QMessageBox.information(
            self, "Empleado eliminado",
            f"El empleado {empleado['nombre']} fue eliminado correctamente."
        )

    def estado_empleado(self):
        eid = self._empleado_id()
        if eid is None:
            return
        with conectar_bd() as c:
            row = c.execute("SELECT estado FROM empleados WHERE id=?", (eid,)).fetchone()
            if row is None:
                QMessageBox.warning(self, "No encontrado", "No se encontró el empleado.")
                return
            if row["estado"] == "Activo":
                nuevo = "Inactivo"
                fecha_baja = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            else:
                nuevo = "Activo"
                fecha_baja = None
            c.execute(
                "UPDATE empleados SET estado=?, fecha_baja=? WHERE id=?",
                (nuevo, fecha_baja, eid)
            )
        sincronizar_documentos_txt()
        self.cargar_tabla_empleados()
        registrar_actividad(
            getattr(self, "usuario_autorizado", "Mantenimiento"),
            "Cambió el estado de un empleado"
        )

    def closeEvent(self, event):
        if not self.property("_cerrando_por_navegacion"):
            self.regresar()
        event.accept()


class VentanaGestionEmpleadosUsuario(VentanaAdministracion):
    """Reutiliza las herramientas de empleados, sin exponer las demás áreas de Mantenimiento."""

    def __init__(self, usuario, sesion_id=None):
        self.usuario_autorizado = usuario
        super().__init__(sesion_id)
        self.setWindowTitle("FRUTERÍA ANDRADE - Administración autorizada de empleados")
        # Mantener exclusivamente la pestaña de empleados.
        for indice in reversed(range(self.tabs.count())):
            if indice != 1:
                widget = self.tabs.widget(indice)
                self.tabs.removeTab(indice)
                if widget is not None:
                    widget.deleteLater()
        self.tabs.tabBar().hide()
        self.tabs.setCurrentIndex(0)
        self.tabs.setTabsClosable(False)

    def registrar_pestana(self, indice):
        registrar_actividad(
            self.usuario_autorizado,
            "Consultó la administración de empleados autorizada"
        )

    def regresar(self):
        abrir_ventana_exclusiva(
            VentanaBaseDatos(self.usuario_autorizado, self.sesion_id),
            maximizar=True
        )

    def closeEvent(self, event):
        if not self.property("_cerrando_por_navegacion"):
            self.regresar()
        event.accept()


# ==========================================
# INICIO DE SESION
# ==========================================

class LoginWindow(QMainWindow):

    def __init__(self):
        super().__init__()
        self._login_exitoso = False

        self.setWindowTitle("Frutería Andrade | Control Comercial")
        self.setMinimumSize(860, 580)
        ajustar_a_pantalla(self, 0.80, 0.82, 920, 620)

        central = QWidget()
        central.setObjectName("loginCentral")
        central.setStyleSheet("""
            QWidget#loginCentral {
                background-color: #14243A;
            }
            QFrame#panelBienvenida {
                background: qlineargradient(
                    x1:0, y1:0, x2:1, y2:1,
                    stop:0 #14243A, stop:0.55 #1D3554, stop:1 #2563EB
                );
                border: none;
                border-radius: 22px;
            }
            QFrame#tarjetaAcceso {
                background-color: #FFFFFF;
                border: 1px solid #E2E8F0;
                border-radius: 22px;
            }
            QLabel#marca {
                color: #FFFFFF;
                font-size: 27px;
                font-weight: 800;
                letter-spacing: 2px;
                background: transparent;
            }
            QLabel#submarca {
                color: #C5D4E7;
                font-size: 12px;
                font-weight: 600;
                letter-spacing: 3px;
                background: transparent;
            }
            QLabel#tituloBienvenida {
                color: #FFFFFF;
                font-size: 32px;
                font-weight: 700;
                background: transparent;
            }
            QLabel#textoBienvenida {
                color: #D5E2F2;
                font-size: 15px;
                background: transparent;
            }
            QLabel#reloj {
                color: #FFFFFF;
                font-size: 30px;
                font-weight: 700;
                background: transparent;
            }
            QLabel#fecha {
                color: #C5D4E7;
                font-size: 12px;
                letter-spacing: 1px;
                background: transparent;
            }
            QLabel#tituloAcceso {
                color: #172B4D;
                font-size: 27px;
                font-weight: 800;
                background: transparent;
            }
            QLabel#subtituloAcceso {
                color: #64748B;
                font-size: 13px;
                background: transparent;
            }
            QComboBox, QLineEdit {
                background-color: #F1F5F9;
                color: #172B4D;
                border: 1px solid #D8E1EC;
                border-radius: 10px;
                padding: 10px 12px;
                min-height: 25px;
                font-size: 14px;
                selection-background-color: #BFDBFE;
                selection-color: #172B4D;
            }
            QComboBox:focus, QLineEdit:focus {
                border: 1px solid #2563EB;
                background-color: #FFFFFF;
            }
            QComboBox QAbstractItemView {
                background-color: #FFFFFF;
                color: #172B4D;
                border: 1px solid #D8E1EC;
                selection-background-color: #DBEAFE;
                selection-color: #172B4D;
                padding: 5px;
            }
            QPushButton#botonEntrar {
                background-color: #2563EB;
                color: #FFFFFF;
                border: none;
                border-radius: 11px;
                min-height: 48px;
                font-size: 14px;
                font-weight: 800;
                letter-spacing: 1px;
            }
            QPushButton#botonEntrar:hover {
                background-color: #1D4ED8;
            }
            QPushButton#botonEntrar:pressed {
                background-color: #1E40AF;
            }
            QPushButton#botonRegresarInicio {
                background-color: #F1F5F9;
                color: #334155;
                border: 1px solid #CBD5E1;
                border-radius: 10px;
                min-height: 40px;
                font-size: 12px;
                font-weight: 700;
            }
            QPushButton#botonRegresarInicio:hover {
                background-color: #E2E8F0;
                color: #172B4D;
            }
            QPushButton#botonMostrar {
                background-color: #E2E8F0;
                color: #334155;
                border: none;
                border-radius: 9px;
                min-width: 82px;
                font-size: 11px;
                font-weight: 700;
            }
            QPushButton#botonMostrar:hover {
                background-color: #CBD5E1;
            }
            QLabel#pie {
                color: #94A3B8;
                font-size: 10px;
                background: transparent;
            }
            QLabel#pieOscuro {
                color: #C5D4E7;
                font-size: 11px;
                background: transparent;
            }
        """)
        self.setCentralWidget(central)

        principal = QHBoxLayout(central)
        principal.setContentsMargins(22, 22, 22, 22)
        principal.setSpacing(18)

        panel = QFrame()
        panel.setObjectName("panelBienvenida")
        panel_layout = QVBoxLayout(panel)
        panel_layout.setContentsMargins(34, 30, 34, 26)
        panel_layout.setSpacing(14)

        encabezado = QHBoxLayout()
        logo_label = QLabel()
        logo_label.setAlignment(Qt.AlignLeft | Qt.AlignVCenter)
        logo_label.setFixedSize(112, 82)

        if RUTA_LOGO:
            pixmap = QPixmap(str(RUTA_LOGO))
            if not pixmap.isNull():
                logo_label.setPixmap(
                    pixmap.scaled(108, 78, Qt.KeepAspectRatio, Qt.SmoothTransformation)
                )
            else:
                logo_label.setText("FA")
                logo_label.setStyleSheet(
                    "color:white;font-size:32px;font-weight:900;background:transparent;"
                )
        else:
            logo_label.setText("FA")
            logo_label.setStyleSheet(
                "color:white;font-size:32px;font-weight:900;background:transparent;"
            )

        marca_col = QVBoxLayout()
        marca = QLabel("FRUTERÍA ANDRADE")
        marca.setObjectName("marca")
        submarca = QLabel("CONTROL COMERCIAL")
        submarca.setObjectName("submarca")
        marca_col.addWidget(marca)
        marca_col.addWidget(submarca)
        encabezado.addWidget(logo_label)
        encabezado.addLayout(marca_col, 1)
        panel_layout.addLayout(encabezado)

        panel_layout.addStretch(1)

        self.bienvenida_personalizada = QLabel("¡Bienvenido!")
        self.bienvenida_personalizada.setObjectName("tituloBienvenida")
        self.bienvenida_personalizada.setWordWrap(True)

        descripcion = QLabel(
            "Administra las operaciones de tu negocio desde un solo lugar."
        )
        descripcion.setObjectName("textoBienvenida")
        descripcion.setWordWrap(True)

        panel_layout.addWidget(self.bienvenida_personalizada)
        panel_layout.addWidget(descripcion)
        panel_layout.addSpacing(12)

        for texto in (
            "  •  Administración y registros",
            "  •  Monitoreo y seguridad",
            "  •  Control de operaciones",
        ):
            item = QLabel(texto)
            item.setObjectName("textoBienvenida")
            panel_layout.addWidget(item)

        panel_layout.addStretch(2)

        reloj_contenedor = QVBoxLayout()
        self.reloj = QLabel()
        self.reloj.setObjectName("reloj")
        self.fecha = QLabel()
        self.fecha.setObjectName("fecha")
        reloj_contenedor.addWidget(self.reloj)
        reloj_contenedor.addWidget(self.fecha)
        panel_layout.addLayout(reloj_contenedor)

        pie_izquierdo = QLabel("SISTEMA DE GESTIÓN · ACCESO AUTORIZADO")
        pie_izquierdo.setObjectName("pieOscuro")
        panel_layout.addWidget(pie_izquierdo)

        tarjeta = QFrame()
        tarjeta.setObjectName("tarjetaAcceso")
        tarjeta.setMaximumWidth(420)
        tarjeta_layout = QVBoxLayout(tarjeta)
        tarjeta_layout.setContentsMargins(36, 34, 36, 28)
        tarjeta_layout.setSpacing(12)

        tarjeta_layout.addStretch(1)

        titulo_acceso = QLabel("Iniciar sesión")
        titulo_acceso.setObjectName("tituloAcceso")
        titulo_acceso.setAlignment(Qt.AlignCenter)

        subtitulo_acceso = QLabel("Ingresa tus credenciales para continuar")
        subtitulo_acceso.setObjectName("subtituloAcceso")
        subtitulo_acceso.setAlignment(Qt.AlignCenter)
        subtitulo_acceso.setWordWrap(True)

        tarjeta_layout.addWidget(titulo_acceso)
        tarjeta_layout.addWidget(subtitulo_acceso)
        tarjeta_layout.addSpacing(18)

        etiqueta_usuario = QLabel("USUARIO")
        etiqueta_usuario.setStyleSheet("color:#334155;font-size:12px;font-weight:700;")

        self.usuario = QComboBox()
        self.usuario.setFixedHeight(48)
        self.actualizar_usuarios()
        self.usuario.currentTextChanged.connect(self.actualizar_bienvenida)

        tarjeta_layout.addWidget(etiqueta_usuario)
        tarjeta_layout.addWidget(self.usuario)

        self.estado_conexion_login = QLabel("")
        self.estado_conexion_login.setWordWrap(True)
        self.estado_conexion_login.setStyleSheet("color:#B45309;font-size:11px;font-weight:700;")
        if self.usuario.count() == 0 and not es_terminal_checador():
            self.estado_conexion_login.setText(
                "SIN CONEXIÓN CON LA BASE DE DATOS CENTRAL. Verifica el servidor y la configuración de red."
            )
        tarjeta_layout.addWidget(self.estado_conexion_login)

        etiqueta_password = QLabel("CONTRASEÑA")
        etiqueta_password.setStyleSheet("color:#334155;font-size:12px;font-weight:700;")

        fila_password = QHBoxLayout()
        fila_password.setSpacing(7)
        self.password = QLineEdit()
        self.password.setPlaceholderText("Introduce tu contraseña")
        self.password.setEchoMode(QLineEdit.Password)
        self.password.setFixedHeight(48)
        self.password.returnPressed.connect(self.iniciar_sesion)

        self.boton_mostrar = QPushButton("MOSTRAR")
        self.boton_mostrar.setObjectName("botonMostrar")
        self.boton_mostrar.setCheckable(True)
        self.boton_mostrar.setFixedHeight(48)
        self.boton_mostrar.toggled.connect(self.alternar_password)

        fila_password.addWidget(self.password, 1)
        fila_password.addWidget(self.boton_mostrar)
        tarjeta_layout.addWidget(etiqueta_password)
        tarjeta_layout.addLayout(fila_password)
        tarjeta_layout.addSpacing(10)

        boton = QPushButton("ENTRAR   →")
        boton.setObjectName("botonEntrar")
        boton.setCursor(Qt.PointingHandCursor)
        boton.clicked.connect(self.iniciar_sesion)
        tarjeta_layout.addWidget(boton)

        boton_regresar_inicio = QPushButton("←  Regresar a pantalla inicial")
        boton_regresar_inicio.setObjectName("botonRegresarInicio")
        boton_regresar_inicio.setCursor(Qt.PointingHandCursor)
        boton_regresar_inicio.clicked.connect(self.regresar_a_inicio)
        tarjeta_layout.addWidget(boton_regresar_inicio)

        tarjeta_layout.addStretch(2)

        pie = QLabel("© FRUTERÍA ANDRADE")
        pie.setObjectName("pie")
        pie.setAlignment(Qt.AlignCenter)
        tarjeta_layout.addWidget(pie)

        principal.addWidget(panel, 6)
        principal.addWidget(tarjeta, 5)

        self.temporizador_reloj = QTimer(self)
        self.temporizador_reloj.timeout.connect(self.actualizar_reloj)
        self.temporizador_reloj.start(1000)
        self.actualizar_reloj()
        self.actualizar_bienvenida(self.usuario.currentText())

        self.setWindowOpacity(0.0)
        self.animacion_entrada = QPropertyAnimation(self, b"windowOpacity", self)
        self.animacion_entrada.setDuration(450)
        self.animacion_entrada.setStartValue(0.0)
        self.animacion_entrada.setEndValue(1.0)
        self.animacion_entrada.setEasingCurve(QEasingCurve.OutCubic)
        self.animacion_entrada.start()

    def actualizar_reloj(self):
        ahora = datetime.now()
        self.reloj.setText(ahora.strftime("%H:%M:%S"))
        self.fecha.setText(ahora.strftime("%d/%m/%Y").upper())

    def actualizar_bienvenida(self, nombre):
        nombre = (nombre or "").strip()
        if nombre.lower() == "mantenimiento":
            self.bienvenida_personalizada.setText("¡Hola, Ingeniero!")
        elif nombre:
            self.bienvenida_personalizada.setText(f"¡Hola, {nombre}!")
        else:
            self.bienvenida_personalizada.setText("¡Bienvenido!")

    def alternar_password(self, mostrar):
        if mostrar:
            self.password.setEchoMode(QLineEdit.Normal)
            self.boton_mostrar.setText("OCULTAR")
        else:
            self.password.setEchoMode(QLineEdit.Password)
            self.boton_mostrar.setText("MOSTRAR")

    def actualizar_usuarios(self):
        actual = self.usuario.currentText() if hasattr(self, "usuario") else ""
        self.usuario.clear()
        usuarios = obtener_usuarios_activos()
        self.usuario.addItems([r["nombre"] for r in usuarios])
        idx = self.usuario.findText(actual)
        if idx >= 0:
            self.usuario.setCurrentIndex(idx)
        if hasattr(self, "estado_conexion_login"):
            if not usuarios and not es_terminal_checador():
                self.estado_conexion_login.setText(
                    "SIN CONEXIÓN CON LA BASE DE DATOS CENTRAL. "
                    "Verifica que el servidor esté encendido y que red_config.json sea correcto."
                )
            else:
                self.estado_conexion_login.clear()

    def iniciar_sesion(self):
        # Si la lista no pudo cargarse, reintentar al pulsar ENTRAR y mostrar
        # un mensaje de conexión (no un falso error de contraseña).
        if self.usuario.count() == 0:
            try:
                self.actualizar_usuarios()
            except Exception:
                pass
            if self.usuario.count() == 0:
                QMessageBox.warning(
                    self,
                    "Sin conexión con el servidor",
                    "BASE no puede comunicarse con la base de datos central.\n\n"
                    "Comprueba que el servidor Frutería Andrade esté encendido, "
                    "que la dirección IP sea correcta y vuelve a intentarlo."
                )
                return

        nombre = self.usuario.currentText()
        password = self.password.text()

        try:
            usuario_valido = validar_usuario(nombre, password)
        except (ConnectionError, RuntimeError, json.JSONDecodeError, OSError):
            QMessageBox.warning(
                self,
                "Sin conexión con el servidor",
                "No fue posible validar las credenciales porque BASE perdió la conexión "
                "con la base de datos central.\n\nInténtalo nuevamente cuando se recupere la conexión."
            )
            return

        if not usuario_valido:
            QMessageBox.warning(
                self,
                "Acceso denegado",
                "El usuario o la contraseña son incorrectos."
            )
            self.password.clear()
            self.password.setFocus()
            return

        try:
            try:
                sesion_id = registrar_inicio_sesion(nombre)
            except ConnectionError:
                if nombre == "Mantenimiento" and obtener_rol_equipo() in ("servidor", "mantenimiento"):
                    sesion_id = None
                else:
                    raise

            # Construir la ventana antes de cerrar la pantalla de acceso.
            if nombre == "Mantenimiento":
                nueva_ventana = VentanaMantenimiento(sesion_id)
            else:
                nueva_ventana = VentanaPrincipal(nombre, sesion_id)

            self._login_exitoso = True
            abrir_ventana_exclusiva(nueva_ventana, maximizar=True)

        except Exception:
            self._login_exitoso = False
            import traceback
            detalle = traceback.format_exc()
            try:
                ruta_error = obtener_ruta_base() / "error_inicio_sesion.txt"
                ruta_error.write_text(detalle, encoding="utf-8")
            except Exception:
                ruta_error = None

            QMessageBox.critical(
                self,
                "No se pudo abrir el panel",
                "Ocurrió un error al preparar la ventana después del inicio de sesión. "
                "La pantalla de acceso se mantendrá abierta.\n\n"
                "Detalle guardado en: "
                + (str(ruta_error) if ruta_error else "no se pudo guardar el archivo")
            )

    def regresar_a_inicio(self):
        abrir_ventana_exclusiva(PantallaInicio(), maximizar=False)

    def closeEvent(self, event):
        if not self._login_exitoso and not self.property("_cerrando_por_navegacion"):
            abrir_ventana_exclusiva(PantallaInicio(), maximizar=False)
        event.accept()


# ==========================================
# REGISTRO DE ERRORES NO CONTROLADOS
# ==========================================

def registrar_error_no_controlado(tipo, valor, tb):
    """Guarda excepciones de callbacks/ventanas para poder localizar cierres inesperados."""
    import traceback
    try:
        ruta = obtener_ruta_base() / "error_programa.txt"
        with ruta.open("a", encoding="utf-8") as archivo:
            archivo.write("\\n" + "=" * 78 + "\\n")
            archivo.write(datetime.now().strftime("%Y-%m-%d %H:%M:%S") + "\\n")
            traceback.print_exception(tipo, valor, tb, file=archivo)
    except Exception:
        pass
    sys.__excepthook__(tipo, valor, tb)


# ==========================================
# EJECUTAR PROGRAMA
# ==========================================



def iniciar_servidor_local_automatico():
    """Inicia FA_SERVER oculto y espera a que est? listo antes de abrir BASE."""
    if obtener_rol_equipo() != "servidor":
        return

    carpeta_servidor = obtener_ruta_base() / "FA_SERVER"
    ejecutable = carpeta_servidor / "FA_SERVER.exe"

    try:
        with socket.create_connection(("127.0.0.1", 8767), timeout=0.5):
            print("Servidor LAN ya activo.")
            return
    except OSError:
        pass

    if not ejecutable.is_file():
        print(f"No se encontr? el servidor LAN: {ejecutable}")
        return

    try:
        subprocess.Popen(
            [str(ejecutable)],
            cwd=str(carpeta_servidor),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except Exception as exc:
        raise RuntimeError(f"No fue posible iniciar FA_SERVER: {exc}") from exc

    limite = time.monotonic() + 15
    while time.monotonic() < limite:
        try:
            with socket.create_connection(("127.0.0.1", 8767), timeout=0.5):
                print("Servidor LAN listo.")
                return
        except OSError:
            time.sleep(0.25)

    raise RuntimeError("FA_SERVER no respondi? en 15 segundos. No se puede abrir BASE.")


_proceso_agente_sucursal = None


def iniciar_agente_sucursal():
    """Inicia ?nicamente el agente correspondiente a esta BASE."""
    global _proceso_agente_sucursal

    if obtener_rol_equipo() != "servidor":
        return

    carpeta_agente = obtener_ruta_base() / "FA_AGENT"
    ejecutable = carpeta_agente / "FA_CONECTOR.exe"

    if not ejecutable.is_file():
        print(f"No se encontr? el agente de sucursal: {ejecutable}")
        return

    try:
        _proceso_agente_sucursal = subprocess.Popen(
            [str(ejecutable)],
            cwd=str(carpeta_agente),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        print("Agente de sucursal iniciado.")
    except Exception as exc:
        _proceso_agente_sucursal = None
        print(f"No fue posible iniciar el agente de sucursal: {exc}")


def detener_agente_sucursal():
    """Cierra el agente y todos sus procesos hijos, sin afectar FA_SERVER."""
    global _proceso_agente_sucursal

    proceso = _proceso_agente_sucursal
    _proceso_agente_sucursal = None

    if proceso is None:
        return

    try:
        subprocess.run(
            ["taskkill", "/PID", str(proceso.pid), "/T", "/F"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
            check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        try:
            proceso.wait(timeout=5)
        except subprocess.TimeoutExpired:
            if proceso.poll() is None:
                proceso.kill()
                proceso.wait()
        print("Agente de sucursal y procesos hijos detenidos.")
    except Exception as exc:
        print(f"No fue posible detener el ?rbol del agente: {exc}")


if __name__ == "__main__":

    sys.excepthook = registrar_error_no_controlado

    iniciar_servidor_local_automatico()

    app = QApplication(sys.argv)
    app.aboutToQuit.connect(detener_agente_sucursal)
    iniciar_agente_sucursal()
    app.setQuitOnLastWindowClosed(False)
    filtro_cierre = FiltroCierrePrograma(app)
    app.installEventFilter(filtro_cierre)
    filtro_tamano_ventanas = AjusteAutomaticoVentanas(app)
    app.installEventFilter(filtro_tamano_ventanas)

    app.setStyleSheet(app.styleSheet() + """
        QMessageBox, QInputDialog {
            background-color: #FFFFFF;
            color: #172B4D;
        }

        QMessageBox QLabel, QInputDialog QLabel {
            color: #172B4D;
            background-color: transparent;
            font-size: 14px;
        }

        QMessageBox QPushButton, QInputDialog QPushButton {
            background-color: #2563EB;
            color: #FFFFFF;
            border: none;
            border-radius: 7px;
            min-width: 85px;
            min-height: 32px;
            padding: 6px 14px;
            font-size: 13px;
            font-weight: bold;
        }

        QMessageBox QPushButton:hover, QInputDialog QPushButton:hover {
            background-color: #1D4ED8;
            color: #FFFFFF;
        }

        QMessageBox QPushButton:pressed, QInputDialog QPushButton:pressed {
            background-color: #1E40AF;
            color: #FFFFFF;
        }
    """)

    try:
        inicializar_base_datos()
    except (ConnectionError, RuntimeError, json.JSONDecodeError, OSError) as error_inicio_red:
        if not puede_abrir_sin_servidor():
            raise
        # BASE puede mostrar la pantalla de bienvenida y el formulario de acceso,
        # pero NO cambia a una base local ni permite validar usuarios sin servidor.
        try:
            (obtener_ruta_base() / "error_conexion_inicio.txt").write_text(
                f"{datetime.now():%Y-%m-%d %H:%M:%S}\n{type(error_inicio_red).__name__}: {error_inicio_red}\n",
                encoding="utf-8"
            )
        except Exception:
            pass

    # BASE inicia el programador de reportes desde el arranque, incluso antes
    # de iniciar sesión o abrir Mantenimiento. CHECADOR no ejecuta envíos.
    if not es_terminal_checador():
        _TIMER_REPORTES_CORREO = QTimer(app)
        _TIMER_REPORTES_CORREO.timeout.connect(
            VentanaMantenimiento.procesar_horarios_envio_programados
        )
        _TIMER_REPORTES_CORREO.start(30 * 1000)
        QTimer.singleShot(5000, intentar_enviar_reportes_pendientes)

    abrir_ventana_exclusiva(PantallaBienvenida(), maximizar=False)

    sys.exit(app.exec())