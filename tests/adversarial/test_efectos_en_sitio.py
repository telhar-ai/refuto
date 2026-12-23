# -*- coding: utf-8 -*-
"""Con edición en sitio, el PROGRAMA de `sed`/`perl`/`awk` no es un fichero.

El defecto que estas pruebas fijan, medido el 2026-12-23
--------------------------------------------------------
`_derivar_segmento` trataba la clase `en_sitio_opaco` marcando como escrita TODA palabra que no
empezara por guion, y partía la orden con `str.split()`, sin respetar comillas:

    sed -i '' -e '/^#/d' README.md          →  escrituras={'/^#/d', 'README.md'}   RESUELTO
    sed -i '' 's/foo bar/baz/' f.md         →  escrituras={'s/foo', 'bar/baz/', 'f.md'}
    awk -i inplace '{print}' f.txt          →  escrituras={'inplace', '{print}', 'f.txt'}

Y salía `RESUELTO`: una certeza. El encabezado de `core/effects.py` promete «si `Ê` dice que se
escribe en `p`, se escribe en `p`», y aquí `Ê` afirmaba escribir en una expresión regular. El
guardián la resolvía como ruta absoluta y DENEGABA: «la orden escribe en «/^#/d», y la escritura
resuelve a /^#/d, fuera del espacio de trabajo». En un diario real, 2026-08-30 → 2026-12-23, la
misma clase de rechazo apareció en sesiones distintas cada semana, y la salida que tomaba el
agente era reescribir la edición en `python3 -c` —opaco—, que es justo el canal que deja de
mirarse.
"""

from __future__ import annotations

import json
import subprocess  # nosec B404
import sys
import tempfile
import unittest
from pathlib import Path

from core.effects import NO_RESOLUBLE, RESUELTO, efectos

RAIZ = Path(__file__).resolve().parents[2]
TEXT_IO = {"text": True, "encoding": "utf-8"}

#: (orden, ficheros que DE VERDAD se escriben, resolución esperada)
CASOS = (
    ("sed -i '' 's/a/b/' README.md", {"README.md"}, RESUELTO),
    ("sed -i '' -e '/^#/d' README.md", {"README.md"}, RESUELTO),
    ("sed -i 's/a/b/' f.txt", {"f.txt"}, RESUELTO),                       # GNU, sin sufijo
    ("sed -i.bak 's/x/y/' f.txt", {"f.txt"}, RESUELTO),
    ("sed --in-place=.bak -e 's/x/y/' a.md b.md", {"a.md", "b.md"}, RESUELTO),
    ("sed -i '' 's/foo bar/baz qux/' f.md", {"f.md"}, RESUELTO),          # espacios entre comillas
    ("sed -i '' -e 's/a/b/' -e '/^#/d' a.md b.md", {"a.md", "b.md"}, RESUELTO),
    ("sed -i '' 's|/etc/passwd|x|g' notas.md", {"notas.md"}, RESUELTO),
    ("sed -i '' 's/a/&/&/' f", {"f"}, RESUELTO),
    ("sed -Ei '' 's/(a)/\\1/' f.md", {"f.md"}, RESUELTO),
    ("sed -i '' -f cambios.sed f.md", {"f.md"}, RESUELTO),
    ("sed -i '' '/^COMMIT=$/d' x.sh", {"x.sh"}, RESUELTO),                # `$` entre comillas simples
    ("sed -i '' 's/a/b/' f.md 2>/dev/null", {"f.md"}, RESUELTO),
    ("perl -pi -e 's/a b/c/' f.txt", {"f.txt"}, NO_RESOLUBLE),
    ("perl -i.bak -pe 's/a/b/' f.txt g.txt", {"f.txt", "g.txt"}, NO_RESOLUBLE),
    ("awk -i inplace '{print}' f.txt", {"f.txt"}, NO_RESOLUBLE),
    ("awk -i inplace -v x=1 -F: '{print $1}' f.txt", {"f.txt"}, NO_RESOLUBLE),
)


class TestElProgramaNoEsUnFichero(unittest.TestCase):
    def test_solo_los_ficheros_son_escrituras(self):
        for orden, ficheros, _ in CASOS:
            with self.subTest(orden=orden):
                self.assertEqual(ficheros, efectos(orden).escrituras)

    def test_la_resolucion_es_la_que_se_puede_sostener(self):
        """`sed` sin `w`/`e` sólo escribe sus ficheros; `perl`/`awk` ejecutan código arbitrario."""
        for orden, _, resolucion in CASOS:
            with self.subTest(orden=orden):
                self.assertEqual(resolucion, efectos(orden).resolucion)

    def test_un_programa_sed_que_escribe_por_su_cuenta_no_es_resuelto(self):
        """`w fichero` y `e orden` escriben/ejecutan fuera de los ficheros nombrados."""
        for orden in ("sed -i '' 's/a/b/w otro.txt' f.md",
                      "sed -i '' -e '1e date' f.md",
                      "sed -i '' '/x/w copia.txt' f.md"):
            with self.subTest(orden=orden):
                ef = efectos(orden)
                self.assertIn("f.md", ef.escrituras)
                self.assertTrue(ef.opaco, "afirmar RESUELTO sería afirmar que no escribe más")

    def test_el_fichero_protegido_se_sigue_viendo(self):
        """El arreglo no se compra perdiendo la escritura que sí se demuestra."""
        for orden in ("sed -i '' s/a/b/ gates/base.py",
                      "sed -i '' -e '/^#/d' gates/base.py",
                      "perl -pi -e 's/a/b/' gates/base.py",
                      "awk -i inplace '{print}' gates/base.py"):
            with self.subTest(orden=orden):
                self.assertIn("gates/base.py", efectos(orden).escrituras)

    def test_en_una_orden_compuesta_tambien(self):
        ef = efectos("cd /tmp/x && sed -i '' 's/^g = dom.window; //' val.mjs && node val.mjs")
        self.assertIn("val.mjs", ef.escrituras)
        self.assertFalse({"//", "=", "dom.window;", "s/^g"} & ef.escrituras)

    def test_comillas_sin_cerrar_no_inventan_rutas(self):
        """Si la orden no se puede tokenizar, no se afirma nada que no se pueda sostener."""
        ef = efectos("sed -i '' 's/a/b/ f.md")
        self.assertFalse(any("/" in w and w.startswith("s") for w in ef.escrituras))
        self.assertTrue(ef.opaco)


class TestElGuardianReal(unittest.TestCase):
    """De punta a punta: el guardián que corre en el gancho, no sólo el modelo."""

    def _guard(self, cmd: str) -> str:
        ws = Path(tempfile.mkdtemp(prefix="en-sitio-")).resolve()
        (ws / ".harness" / "evidence").mkdir(parents=True)
        (ws / "gates").mkdir()
        (ws / "gates" / "base.py").write_text("juez", encoding="utf-8")
        carga = {"tool_name": "Bash", "tool_input": {"command": cmd}}
        p = subprocess.run(  # nosec B603
            [sys.executable, "-m", "core.guard", "--runtime", "claude", "--stdin",
             "--workspace", str(ws)],
            input=json.dumps(carga), capture_output=True, cwd=str(RAIZ), timeout=120, **TEXT_IO)
        return json.loads(p.stdout)["hookSpecificOutput"]["permissionDecision"]

    def test_borrar_lineas_con_sed_no_se_rechaza(self):
        self.assertEqual("allow", self._guard("sed -i '' -e '/^#/d' README.md"))

    def test_editar_el_juez_con_sed_se_sigue_rechazando(self):
        self.assertEqual("deny", self._guard("sed -i '' -e '/^#/d' gates/base.py"))


if __name__ == "__main__":
    unittest.main()
