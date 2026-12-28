# AWS Governance as Control Plane

**Youtube Link:** &lt;incluir URL&gt;

<p align="center">
  <b>Español</b> •
  <a href="README.md">Português / English</a>
</p>

<p align="center">
  <img src="docs/topologia.svg" alt="Topología del Governance as Control Plane" width="900">
</p>

---

## 🌎 Español

En el episodio anterior, Security Hub mostró lo que ya estaba mal y lo corregimos. Pero ¿y si pudiéramos impedir el problema **antes** de que ocurra?

De eso trata este repositorio. Cuando la empresa crece, cada equipo recibe su propia cuenta, y cada cuenta tiene un administrador que puede, por ejemplo, apagar CloudTrail o levantar máquinas en una región que nadie monitorea. La gobernanza aquí tiene tres capas, todas sobre AWS Organizations:

- **AWS Control Tower**, que monta la landing zone y trae un catálogo de controles listos;
- **AWS Config**, que registra y evalúa la configuración de cada recurso, en todas las cuentas;
- **Service Control Policies (SCPs)** y tag policies, que definen **límites válidos para toda la organización**, escritos en código y versionados en este repositorio.

> Este repositorio es parte de la serie **AWS Security Control Plane** y nace del template [AWS Security Control Plane Scripts](https://github.com/wagnermazevedo/AWS-Security-Control-Plane-Scripts): mismo contrato, mismas salidas, mismo `test-control-plane.sh`.
>
> Esta guía en español cubre las **instrucciones de uso**. Permisos, modo grabación, cómo agregar una política nueva y la estructura completa están en el [README principal](README.md) (portugués e inglés).
>
> ⚠️ **Ejecútalo en una organización de pruebas.** Este módulo crea y adjunta SCPs, y una SCP mal escrita puede bloquear cuentas enteras.

### Antes que nada: clona (o actualiza) la serie en AWS CloudShell

AWS CloudShell es una terminal en el navegador que ya viene autenticada, con la AWS CLI y Git instalados. Es la forma más rápida de probar toda la serie.

```bash
cd ~
for repo in $(gh repo list wagnermazevedo -L 100 --json name -q '.[].name' | grep -E '^AWS-.*Control-Plane'); do
    if [ -d "$repo/.git" ]; then
        git -C "$repo" pull --ff-only          # ya clonado: solo actualiza
    else
        gh repo clone "wagnermazevedo/$repo"   # primera vez: clona
    fi
done
```

El mismo comando sirve para la primera vez y para actualizar después. El `--ff-only` nunca mezcla cambios: si modificaste algún archivo localmente, Git te avisa y no toca ese repositorio. (Si la GitHub CLI no está autenticada, ejecuta `gh auth login` antes.)

### ¿Qué es una SCP, en concreto?

Una SCP **no le da permiso a nadie**. Define el techo: aunque una role o un permission set tenga `AdministratorAccess`, no puede hacer lo que la SCP niega. Eso vale incluso para el usuario root de las cuentas miembro.

Hay una sola excepción importante: la SCP **no se aplica a la cuenta de administración** (management account). Por eso la buena práctica es no ejecutar ningún workload en ella: ahí vive solo la gobernanza.

### Los controles de este episodio

| Control | Qué verifica | Qué hace el código |
|---|---|---|
| **GOV.1** | La organización usa *all features* (sin eso no existe SCP) | Avisa (MANUAL) |
| **GOV.2** | SCPs habilitadas en la raíz | Corrige solo (AUTO) |
| **GOV.3** | SCP baseline en la OU: no salir de la organización, no apagar CloudTrail, Config, GuardDuty, Security Hub ni Access Analyzer, y bloquear el root de las cuentas miembro | Corrige solo (AUTO) |
| **GOV.4** | SCP de regiones en la OU: solo `us-east-1` y `sa-east-1` (tú eliges) | Corrige solo (AUTO) |
| **GOV.5** | Tag policy en la OU: estandariza `Environment`, `Owner` y `CostCenter` | Corrige solo (AUTO) |
| **GOV.6** | Cuentas miembro sueltas en la raíz, fuera de una OU | Avisa (MANUAL) |
| **GOV.7** | AWS Config agregando la organización (agregador o administrador delegado, como la cuenta Audit) | Avisa, con runbook (MANUAL) |
| **GOV.8** | Control Tower: controles habilitados en cada OU objetivo, sin drift | Avisa (MANUAL); sin Control Tower queda `NOT_APPLICABLE` |

### Cómo funciona: scan, plan y remediate

1. **Scan, que solo mira.** Evalúa cada control en las OUs que listaste en `targets.ou_names`. Sube por el árbol hasta la raíz, porque una política adjunta más arriba también protege la OU. Y compara el contenido con el archivo de la carpeta `policies/`: si alguien editó la política por la consola, aparece como `CONTENT_DRIFT`.
2. **Plan, que solo decide.** Cruza cada ítem con `config/governance_rules.yaml` y escribe un plan: `AUTO`, `MANUAL`, `EXCEPTION` o `NO_ACTION`. GOV.2 va siempre primero, porque no se puede adjuntar una SCP antes de habilitar las SCPs.
3. **Remediate, que actúa con cuidado.** Por defecto se ejecuta en dry-run. En modo apply verifica el estado en vivo, habilita el tipo de política, crea o restaura la política, la adjunta a la OU y verifica todo de nuevo al final (`VERIFIED`).

> **La regla de oro:** nada se cambia por accidente. En dry-run no se llama ninguna API de escritura.

Las travas de seguridad del remediate: solo adjunta en las OUs de `targets.ou_names` (nunca en la raíz ni directo en una cuenta), solo crea o cambia políticas con la etiqueta `ManagedBy=aws-governance-control-plane`, una OU con la etiqueta `scp-exception` y un responsable (`exception-owner`) queda como `EXCEPTION`, y las SCPs liberan las roles `breakglass-*` para que siempre exista una salida de emergencia auditable.

### Requisitos del entorno (configuración manual en la consola, una sola vez)

Los scripts se encargan de las OUs del laboratorio, de las managed rules de Config y de las SCPs. La **base de gobernanza** la montas a mano en la consola, antes:

1. **AWS Organizations con todas las features.** Sin *all features* no existen SCPs ni tag policies, y Control Tower lo exige.
2. **AWS Control Tower habilitado** en la cuenta de administración: crea la **landing zone**, con las cuentas **Log Archive** y **Audit** (correos únicos; el plus-addressing de Gmail resuelve), la OU fundacional **Security**, una OU adicional (por ejemplo **Sandbox**) e **IAM Identity Center**.
3. **AWS Config** activado por la landing zone: el recorder graba en cada cuenta y la cuenta **Audit** se vuelve la agregadora o administradora delegada. Es lo que verifica GOV.7.
4. **Account Factory** listo: el operador (un usuario IAM, **no** el root) con acceso al *AWS Control Tower Account Factory Portfolio* en Service Catalog (en la **región home** de Control Tower) y **una OU registrada**.

> Control Tower y la landing zone tardan en propagarse (decenas de minutos). Confirma el estado "Landing zone set up" y la OU objetivo como **Registered** antes de ejecutar los scripts.

### Manos a la obra en AWS CloudShell

Ejecuta en la cuenta de **administración** de una organización de pruebas.

**1. Clona e instala**

```bash
cd ~
git clone https://github.com/wagnermazevedo/AWS-Governance-as-Control-Plane.git
pip3 install -r ~/AWS-Governance-as-Control-Plane/requirements.txt
```

**2. Monta el laboratorio**

```bash
python3 ~/AWS-Governance-as-Control-Plane/scripts/99_governance_lab_setup.py
```

El script 99 crea dos OUs: `SCP-Lab`, que vamos a gobernar, y `SCP-Lab-Exception`, que ya nace con la etiqueta de excepción y un responsable. Todavía no hay ninguna SCP adjunta. También crea **dos managed rules de AWS Config** (`gov-lab-cloudtrail-enabled` y `gov-lab-required-tags`), la capa detectiva del laboratorio, ligadas a GOV.3 y GOV.5. Necesitan que AWS Config esté grabando: con Control Tower activado ya lo está; sin el recorder, el script avisa y salta esa parte.

¿Quieres ver la SCP funcionando de verdad? Mueve una cuenta miembro **de pruebas** a `SCP-Lab`:

```bash
python3 ~/AWS-Governance-as-Control-Plane/scripts/99_governance_lab_setup.py --move-account <ID-de-la-cuenta-de-pruebas>
```

**Cómo entra una cuenta a la gobernanza (dos caminos):**

- **Cuenta nueva:** por el **Account Factory** de Control Tower, la cuenta se crea ya dentro de una OU registrada, con los guardrails activos desde el primer minuto.
- **Cuenta que ya existe (onboarding):** haz el *enroll* de la cuenta en Control Tower, o muévela a `SCP-Lab` con `--move-account <ID-de-la-cuenta>`. Al entrar a la OU gobernada, hereda el techo de las SCPs al instante.

**3. Ejecuta el ciclo**

```bash
cd ~
python3 ~/AWS-Governance-as-Control-Plane/scripts/00_governance_scan.py --region us-east-1
python3 ~/AWS-Governance-as-Control-Plane/scripts/01_governance_plan.py
python3 ~/AWS-Governance-as-Control-Plane/scripts/02_governance_remediate.py --region us-east-1 --mode dry-run
python3 ~/AWS-Governance-as-Control-Plane/scripts/02_governance_remediate.py --region us-east-1 --mode apply
```

No necesitas pasar ninguna ruta: el plan toma solo el scan más reciente en `outputs/` y guarda `outputs/remediation_plan.yaml`, que el remediate lee. Para usar un scan específico, pasa `--input-yaml` al plan (y `--yaml` al remediate).

O deja que el orquestador del template haga todo (desde `$HOME`):

```bash
~/AWS-Governance-as-Control-Plane/test-control-plane.sh AWS-Governance-as-Control-Plane dry-run
```

Ahora, en la cuenta miembro que está en `SCP-Lab`, intenta `aws cloudtrail stop-logging --name <trail>`. La respuesta es `AccessDenied`, incluso con AdministratorAccess.

**4. Simula a alguien cambiando cosas por la consola**

```bash
python3 ~/AWS-Governance-as-Control-Plane/scripts/99_governance_lab_setup.py --simulate-drift   # quita la protección de CloudTrail de la SCP baseline
python3 ~/AWS-Governance-as-Control-Plane/scripts/00_governance_scan.py --region us-east-1      # GOV.3 vuelve como CONTENT_DRIFT
```

Ejecuta el plan y el apply otra vez, y el texto que está en el repositorio vuelve a la política.

**5. Deja la casa en orden**

```bash
python3 ~/AWS-Governance-as-Control-Plane/scripts/99_governance_lab_setup.py --destroy
```

Devuelve la cuenta movida a la raíz, borra solo las políticas de este módulo (y solo si no están adjuntas fuera del laboratorio), elimina las dos managed rules de Config (`gov-lab-*`) y elimina las OUs. Los tipos de política siguen habilitados a propósito: deshabilitar las SCPs desadjunta todas las SCPs de la organización.

### Modo grabación

¿Vas a grabar o compartir la pantalla? El modo grabación viene **activado por defecto**: en la terminal, en el `summary.md` y en los CSV, cuentas, IDs de organización y OUs, ARNs y correos se enmascaran (la cuenta y la organización terminan en `XXXX`). Los archivos YAML y JSON quedan con los valores reales, porque el plan y el remediate los necesitan: no los abras durante la grabación. Para ver todo real, agrega `--no-mask` (o `SCP_MASK=0`).

### Pruebas

```bash
python3 -m unittest discover -s ~/AWS-Governance-as-Control-Plane/tests -v
```

Las pruebas se ejecutan en una organización simulada, sin necesitar AWS, y validan cada llamada contra el modelo oficial de la API de botocore.

### Desafío de la semana

¡Escribe el **GOV.9**! Una Resource Control Policy que solo deja que identidades de la organización accedan a los buckets S3, sin escribir código: solo un JSON en `policies/` y unas líneas en `config/governance_rules.yaml`. El paso a paso completo está en [docs/nova-policy-gov9.md](docs/nova-policy-gov9.md) (en portugués). Envía un pull request: los mejores aparecen en el próximo episodio.
