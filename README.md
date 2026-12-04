# AMPC Studio

La distribución de producción para Windows y Linux es **3.0.2**. Esta carpeta de fuentes y la especificación académica corresponden a la revisión 3.0.0.

Especificación académica de **AMPCPRO6** (Algoritmo Matricial de Permutación Criptográfica, formato protegido versión 6), un contenedor de cifrado autenticado de archivos. El núcleo **AMPC** permuta un alfabeto de 256 símbolos en cada posición, forma un determinante a partir de la suma íntegra de índices y almacena una coordenada de una matriz modular de $`2\times2`$. Cada coordenada pasa por doce rondas de sustitución y rotación. Una red Feistel de siete rondas permuta después el cuerpo completo. HMAC-SHA-512 vincula la cabecera, el cuerpo cifrado y el contenido recuperado.

La interfaz es local. El iniciador ejecuta la CLI o abre una sesión en el navegador. El procesamiento se realiza en el equipo del usuario. La especificación fija los octetos exactos del formato, sus dos direcciones y el alcance de las garantías. El código matemático está en [`algorithm.py`](src/ampc_studio/algorithm.py), [`format6.py`](src/ampc_studio/format6.py) y [`wide.py`](src/ampc_studio/wide.py).

## Descargas y uso

| Plataforma | Paquete | Inicio |
| --- | --- | --- |
| Windows 11 x64 | [ZIP portable](https://raw.githubusercontent.com/JaimeADalton/ampc-studio/main/production/3.0.2/AMPC_Studio_3.0.2_Windows_x64.zip) | Extrae la carpeta completa y abre `ampc-studio.exe`. En PowerShell, `.\ampc-studio.exe --help` muestra la CLI. |
| Linux x86_64 con glibc 2.31 o posterior | [tar.gz portable](https://raw.githubusercontent.com/JaimeADalton/ampc-studio/main/production/3.0.2/AMPC_Studio_3.0.2_Linux_x86_64.tar.gz) | Extrae el paquete completo y ejecuta `./iniciar-ampc.sh`. Añade `--help` para la CLI. |

La [distribución 3.0.2](production/3.0.2/) incluye las [sumas SHA-256](production/3.0.2/SHA256SUMS) y el [informe de validación](production/3.0.2/VALIDACION.txt). La [versión 3.0.0](https://github.com/JaimeADalton/ampc-studio/releases/tag/v3.0.0-rev2) sigue disponible. Ambos paquetes traen el motor C y su runtime. En Windows, usa un volumen con ACL persistentes, como NTFS, para guardar claves y resultados privados. Linux utiliza `xdg-open` para abrir el navegador de escritorio. El subcomando `gui --no-browser` imprime la dirección privada de la sesión.

**En el navegador.** Para cifrar, elige el archivo, genera su clave de recuperación y confirma la copia guardada. Descarga el archivo `.ampc` al terminar. Para recuperar o verificar, selecciona el contenedor e introduce esa misma clave. Guarda la clave por separado. Cierra la sesión desde la interfaz cuando termines.

**En la consola.** Estos ejemplos usan el iniciador de Linux. En Windows sustituye `./iniciar-ampc.sh` por `.\ampc-studio.exe`.

```sh
./iniciar-ampc.sh doctor --json
./iniciar-ampc.sh encrypt "documento.pdf" "documento.pdf.ampc" --recovery-key-file "documento.clave"
./iniciar-ampc.sh inspect "documento.pdf.ampc"
./iniciar-ampc.sh verify "documento.pdf.ampc" --password-file "documento.clave"
./iniciar-ampc.sh decrypt "documento.pdf.ampc" "documento-recuperado.pdf" --password-file "documento.clave"
```

`encrypt` genera una clave de recuperación nueva de 256 bits y la guarda en un archivo privado nuevo con `--recovery-key-file`. En la terminal interactiva también permite copiarla y confirmarla antes de cifrar. `decrypt` y `verify` aceptan el archivo privado de clave, la entrada estándar mediante `--password-stdin` o el aviso interactivo. `inspect` lee metadatos públicos. `verify` autentica y decodifica el archivo completo mediante un sumidero que descarta el contenido. `doctor` comprueba la ida y vuelta, el rechazo de una etiqueta alterada y la disponibilidad del motor. El modificador `--json` permite automatizar las operaciones sin incluir el valor de la clave en el resultado.

### Lectura de la especificación

- [1. Notación y primitivas](#1-notación-y-primitivas)
- [2. Cabecera y claves del contenedor](#2-cabecera-y-claves-del-contenedor)
- [3. Registros y tamaños](#3-registros-y-tamaños)
- [4. Núcleo AMPC v5](#4-núcleo-ampc-v5)
- [5. Feistel de archivo completo](#5-feistel-de-archivo-completo)
- [6. Etiquetas y operaciones completas](#6-etiquetas-y-operaciones-completas)
- [7. Correctitud y alcance criptográfico](#7-correctitud-y-alcance-criptográfico)
- [8. Trazado y límites operativos](#8-trazado-y-límites-operativos)
- [9. Vector académico reproducible](#9-vector-académico-reproducible)
- [10. Construcción y comprobación](#10-construcción-y-comprobación)

## 1. Notación y primitivas

Sea $`\mathcal B=\{0,1,\dots,255\}`$. Un archivo es una palabra $`X\in\mathcal B^*`$. Para una palabra $`X`$, $`|X|`$ mide octetos, $`X[j]`$ usa índices de base cero y $`X[a:b]`$ abarca $`a\le j<b`$. $`\epsilon`$ denota la palabra vacía, $`\Vert`$ concatena y $`\big\Vert`$ concatena de izquierda a derecha por índice creciente. $`X\oplus Y`$ es XOR octeto a octeto entre palabras de igual longitud. Cuando los argumentos son enteros, $`\oplus`$ opera sobre sus representaciones binarias de la anchura indicada. $`\mathrm{pref}_{k}(X)=X[0:k]`$. $`\mathsf a(s)`$ denota los octetos ASCII de la cadena literal $`s`$.

Para un entero $`0\le x<256^w`$, $`\mathrm{BE}_{w}(x)`$ es su serialización **big endian de $`w`$ octetos**, incluidos los ceros iniciales. La inversa es $`\mathrm{Int}(X)`$. En particular, el subíndice indica octetos, de modo que $`\mathrm{BE}_{16}(i)`$ ocupa 128 bits.

```math
\mathrm{BE}_{w}(x)[j]=
\left\lfloor \frac{x}{256^{w-1-j}}\right\rfloor\bmod 256,\qquad
\mathrm{Int}(X)=\sum_{j=0}^{|X|-1}X[j]256^{|X|-1-j}.
```

Escribimos $`H_{256}(K,X)`$ y $`H_{512}(K,X)`$ para HMAC con SHA-256 y SHA-512. Sea $`\mathsf{Hash}_b`$ el hash del mismo nombre y sea $`B_{256}=64`$, $`B_{512}=128`$ el tamaño del bloque en octetos. Para cada $`b`$, $`\bar K_b`$ se obtiene aplicando el hash a $`K`$ si excede $`B_b`$ octetos y rellenando después con ceros a la derecha hasta $`B_b`$. Los símbolos $`\mathtt{36}^{B_b}`$ y $`\mathtt{5c}^{B_b}`$ representan la repetición de ese octeto.

```math
H_b(K,X)=
\mathsf{Hash}_b\!\left[
 (\bar K_b\oplus\mathtt{5c}^{B_b})
 \,\Vert\,
 \mathsf{Hash}_b\!\left((\bar K_b\oplus\mathtt{36}^{B_b})\Vert X\right)
\right].
```

$`\mathrm{SHA256}(X)`$ designa el hash sin clave. $`U_{\ell}`$ denota los $`\ell`$ octetos obtenidos del generador criptográfico del sistema para una llamada nueva. Las sumas seguidas de «$`\bmod m`$» toman el representante en $`\{0,\dots,m-1\}`$. $`\mathbb Z/m\mathbb Z`$ denota el anillo de clases. Se indican por separado la suma en $`\mathbb Z`$ y la suma en ese anillo. [RFC 2104, construcción HMAC](https://www.rfc-editor.org/rfc/rfc2104) · [FIPS 180-4, función SHA](https://doi.org/10.6028/NIST.FIPS.180-4)

## 2. Cabecera y claves del contenedor

La raíz secreta es $`K\gets U_{32}`$. La aplicación genera una raíz para cada cifrado y la presenta como 64 caracteres hexadecimales. El lector aplica la decodificación hexadecimal a la representación textual exacta de 64 caracteres. El cifrado genera además la sal pública $`s\gets U_{16}`$, el nonce público $`N\gets U_{16}`$ y el diversificador público $`v\gets U_{32}`$, en ese orden.

El tamaño de fragmento $`c`$ que escribe la aplicación es $`65\,536`$. El lector implementa el conjunto $`\{4096,16384,65536,262144\}`$ como parte del formato. Los identificadores de protección, núcleo y esquema de llaves son respectivamente $`(3,1,4)`$. La configuración del contenedor fija el núcleo con suma estricta, doce rondas por coordenada y siete rondas exteriores.

| Intervalo $`[a,b)`$ | Tamaño | Campo de la cabecera $`H`$ |
| --- | ---: | --- |
| $`[0,8)`$ | 8 | ASCII `AMPCPRO6` |
| $`[8,9)`$ | 1 | Versión de formato 6 |
| $`[9,10)`$ | 1 | Identificador de protección 3 |
| $`[10,11)`$ | 1 | Identificador de núcleo 1 |
| $`[11,12)`$ | 1 | Identificador de llaves 4 |
| $`[12,16)`$ | 4 | $`\mathrm{BE}_{4}(c)`$ |
| $`[16,32)`$ | 16 | Sal $`s`$ |
| $`[32,48)`$ | 16 | Nonce $`N`$ |
| $`[48,80)`$ | 32 | Diversificador $`v`$ |
| $`[80,84)`$ | 4 | Reservado, debe ser cero |

Usamos $`D=\mathsf a(\texttt{AMPC6/qIND/})`$. Las etiquetas de las fórmulas son las secuencias ASCII exactas. Para $`\ell\in\{\texttt{I},\texttt{W},\texttt{H},\texttt{M},\texttt{V}\}`$ se calcula $`B_\ell`$. El valor abreviado para el núcleo se vuelve a separar por índice de registro $`r`$.

```math
\begin{aligned}
B_\ell &:= H_{512}\!\left(K,\,D\Vert\mathsf a(\texttt{key/})\Vert \mathsf a(\ell)\Vert H\right),\\
K_I &:= \mathrm{pref}_{32}(B_{\texttt{I}}),\qquad
K_W := B_{\texttt{W}},\qquad K_H := B_{\texttt{H}},\\
K_M &:= B_{\texttt{M}},\qquad K_V := B_{\texttt{V}},\\
\kappa_r &:= \mathrm{pref}_{32}\!\left(
 H_{512}\!\left(K_I,D\Vert\mathsf a(\texttt{frame})\Vert\mathrm{BE}_{8}(r)\right)\right),\\
T_H &:= \mathrm{pref}_{32}\!\left(H_{512}\!\left(K_H,D\Vert\mathsf a(\texttt{header})\Vert H\right)\right).
\end{aligned}
```

La raíz tiene entropía de origen del sistema y la separación de subclaves es una evaluación etiquetada de HMAC sobre la cabecera pública entera. $`K_W`$ alimenta la red de archivo, $`K_H`$ autentica la cabecera, $`K_M`$ vincula el contenido al contenedor y $`K_V`$ autentica el contenedor antes de recuperar. Las llaves derivadas se reconstruyen con $`K`$ y $`H`$ en cada operación.

## 3. Registros y tamaños

Sea $`P\in\mathcal B^n`$ el contenido original. Se divide en $`q=\lceil n/c\rceil`$ fragmentos $`P_r=P[rc:\min((r+1)c,n)]`$ para $`0\le r<q`$. Cuando $`n=0`$, $`q=0`$. Cada fragmento crea un registro de tipo $`\tau=1`$. Después se escribe un registro único de tipo $`\tau=2`$, de índice $`r=q`$. Su carga útil es el manifiesto $`M`$, de 48 octetos.

```math
M=\mathrm{BE}_{8}(n)\Vert\mathrm{BE}_{8}(q)\Vert\mathrm{SHA256}(P).
```

Para una carga $`X`$ de $`\ell=|X|`$ octetos, el registro interior antes de AMPC v5 es $`B_{r,\tau}(X)`$. El prefijo interior ocupa 16 octetos y contiene el tipo, un octeto de códec cero, dos octetos reservados en cero y la longitud de $`X`$. El relleno aleatorio alinea el registro a un múltiplo de 28. Este relleno es distinto del relleno final de archivo.

```math
\begin{aligned}
p(\ell)&=(-16-\ell)\bmod 28,\\
B_{r,\tau}(X)&=\mathsf a(\texttt{REC6})\Vert\mathrm{BE}_{1}(\tau)
  \Vert\mathrm{BE}_{1}(0)\Vert\mathrm{BE}_{2}(0)
  \Vert\mathrm{BE}_{8}(\ell)\Vert X\Vert U_{p(\ell)},\\
g(\ell)&=\left\lceil\frac{16+\ell}{28}\right\rceil,\qquad
f(\ell)=32g(\ell),\qquad b(\ell)=8+f(\ell),\\
A_r&=\mathsf{AMPC5}_{\kappa_r,N,v}\bigl(B_{r,\tau}(X)\bigr),\\
J_r&=\mathrm{BE}_{8}(|A_r|)\Vert A_r .
\end{aligned}
```

$`g(\ell)`$ es el número de bloques v5 de 28 octetos. Cada bloque se convierte en 32. Longitud y coordenadas se incluyen en el cuerpo previo a la permutación. Se concatena el relleno aleatorio de 256 octetos al final.

```math
S=\left(\big\Vert_{r=0}^{q}J_r\right)\Vert U_{256}.
```

Con $`n=ac+t`$ y $`0\le t<c`$, la longitud del cuerpo $`s_B`$ y la longitud de archivo $`L`$ se calculan antes de conocer las claves. Cada $`b(\ell)`$ es múltiplo de 8, por lo que el cuerpo tiene dos mitades de longitud entera.

```math
\begin{aligned}
s_B=|S| &= a\,b(c)+\mathbf 1_{\{t>0\}}\,b(t)+b(48)+256,\\
L(n;c)&=252+s_B.
\end{aligned}
```

El manifiesto aporta $`b(48)=104`$ octetos. Un archivo vacío ocupa 612 octetos, con $`s_B=360`$. Para $`n=2\,800\,000`$ y $`c=65\,536`$, $`a=42`$, $`t=47\,488`$ y $`L(n;c)=3\,202\,908`$ octetos. El tamaño codificado agrupa algunos tamaños contiguos y deja visible la clase de longitudes que corresponde a $`(c,L)`$.

## 4. Núcleo AMPC v5

La transformación del registro recibe el cuerpo interior ya alineado, $`\kappa_r`$, $`N`$ y $`v`$. En las fórmulas de esta sección se abrevia $`k=\kappa_r`$, $`m=1`$ para la codificación de suma íntegra, $`u=28`$ para el tamaño de entrada, $`w=32`$ para el de salida y $`R=12`$ para las rondas por coordenada. Cada bloque tiene índice $`i`$ dentro del registro. La cadena y la numeración vuelven a empezar en cada registro con su propia clave $`\kappa_r`$.

### 4.1 Expansor de material por etiquetas

Para una llave $`z`$, etiqueta $`L\in\mathcal B^*`$ y longitud $`d`$, se define el expansor exacto usado por el núcleo. El contador tiene cuatro octetos y se inicia en uno. Un resultado de longitud cero es $`\epsilon`$.

```math
\begin{aligned}
T_0&=\epsilon,\\
T_{\nu}&=H_{256}\!\left(z,T_{\nu-1}\Vert L\Vert \mathrm{BE}_{4}(\nu)\right),
       \qquad 1\le \nu\le\left\lceil d/32\right\rceil,\\
E_z(L,d)&=\mathrm{pref}_{d}\!\left(\big\Vert_{\nu=1}^{\lceil d/32\rceil}T_\nu\right).
\end{aligned}
```

El contador, la entrada y el truncado forman parte del protocolo AMPC. El algoritmo emplea este expansor para llaves de sustitución, matrices y material de difusión.

### 4.2 Estado encadenado y separación por bloque

Antes del bloque cero se inicia $`\Gamma_0`$. Para el bloque $`i`$, $`\delta_i`$ es su dominio y $`\mu_i`$ es la semilla de la matriz. Los tamaños que aparecen en sus entradas son parte del dominio.

```math
\begin{aligned}
\Gamma_0 &= H_{256}\!\left(k,
  \mathsf a(\texttt{det-v5-chain0})\Vert N\Vert v\Vert
  \mathrm{BE}_{1}(m)\Vert\mathrm{BE}_{1}(R)\right),\\
\delta_i &= H_{256}\!\left(k,
  \mathsf a(\texttt{det-v5-block-domain})\Vert N\Vert v\Vert\Gamma_i
  \Vert\mathrm{BE}_{16}(i)\Vert\mathrm{BE}_{1}(m)\right),\\
\mu_i &= H_{256}\!\left(k,
  \mathsf a(\texttt{det-v5-matrix-seed})\Vert\delta_i\Vert\Gamma_i
  \Vert\mathrm{BE}_{16}(i)\Vert\mathrm{BE}_{1}(m)\Vert\mathrm{BE}_{2}(w)\right).
\end{aligned}
```

Cuando $`C_i\in\mathcal B^{32}`$ es la coordenada **después** de las doce rondas, ambos sentidos avanzan la cadena a partir de esos mismos octetos.

```math
\Gamma_{i+1}=H_{256}\!\left(k,
  \mathsf a(\texttt{det-v5-chain})\Vert\Gamma_i
  \Vert\mathrm{BE}_{16}(i)\Vert\mathrm{BE}_{2}(|C_i|)\Vert C_i\right).
```

Así, el bloque $`i+1`$ recibe un estado que depende de la coordenada almacenada del bloque $`i`$. Esta dependencia se reinicia al cambiar de registro.

### 4.3 Permutación de un octeto

Representamos un octeto $`x=16L_0+R_0`$ mediante los dos nibbles $`L_0,R_0\in\{0,\ldots,15\}`$. Para la secuencia $`\boldsymbol k=(k_0,\dots,k_{11})`$ de llaves de cuatro bits, $`\Pi_{\boldsymbol k}`$ es la red Feistel sobre los dos nibbles. Denotamos por $`\mathrm{lo}_4(z)=z\bmod16`$ el nibble inferior.

```math
\begin{aligned}
F(R,k)&=\mathrm{lo}_4(7R)\oplus k
        \oplus\mathrm{lo}_4(2R)\oplus\lfloor R/2\rfloor,\\
L_{t+1}&=R_t,\qquad
R_{t+1}=L_t\oplus F(R_t,k_t),
      \qquad t=0,\ldots,11,\\
\Pi_{\boldsymbol k}(x)&=16L_{12}+R_{12}.
\end{aligned}
```

El inverso aplica las llaves en orden decreciente. Para cada $`t`$ se recupera

```math
(L_t,R_t)=\left(R_{t+1}\oplus F(L_{t+1},k_t),\,L_{t+1}\right).
```

Cada ronda es biyectiva para cualquier $`F`$. Por composición, $`\Pi_{\boldsymbol k}\in\mathrm{Sym}(\mathcal B)`$. La operación $`\mathrm{nib}(X)`$ enumera, de cada octeto sucesivo $`x`$, primero $`x\bmod16`$ y luego $`\lfloor x/16\rfloor`$.

### 4.4 Alfabeto por posición y suma de índices

Sea $`X_i\in\mathcal B^{28}`$ el bloque a transformar y sea $`0\le j<28`$ una posición. Se usa el índice $`\pi=28i+j`$ dentro del registro. La semilla posicional $`z_{i,j}`$ genera tanto el alfabeto como el símbolo secreto de esa posición.

```math
\begin{aligned}
z_{i,j}&=H_{256}\!\left(k,\mathsf a(\texttt{symbol})\Vert\delta_i\Vert\mathrm{BE}_{16}(\pi)\right),\\
\boldsymbol k_{i,j}&=\mathrm{nib}\!\left(E_{z_{i,j}}(\mathsf a(\texttt{alphabet-feistel}),8)\right)[0:12],\\
\Pi_{i,j}&=\Pi_{\boldsymbol k_{i,j}},\\
e_{i,j}&=E_{z_{i,j}}(\mathsf a(\texttt{password-symbol}),1)[0],\\
h_{i,j}&=\Pi_{i,j}^{-1}(e_{i,j}),\qquad
x_{i,j}=\Pi_{i,j}^{-1}(X_i[j]),\\
d_{i,j}&=x_{i,j}+h_{i,j}\qquad\text{en }\mathbb Z .
\end{aligned}
```

El alfabeto explícito, si se materializa, es la palabra $`(\Pi_{i,j}(0),\ldots,\Pi_{i,j}(255))`$. Se deriva un mapa completo en cada posición usando su semilla. Dos posiciones podrían obtener el mismo mapa por coincidencia. El motor calcula la permutación o su inversa al vuelo.

La relación tipo Vigenère consiste en sumar dos índices del mismo alfabeto. La suma total toma un valor entre 0 y 510. Por ejemplo, si el índice del dato es 232 y el desplazamiento es 181, se escribe el dígito 413. En el inverso se resta 181 para recuperar 232 y se consulta el alfabeto. En general,

```math
X_i[j]=\Pi_{i,j}(d_{i,j}-h_{i,j}),
\qquad 0\le d_{i,j}-h_{i,j}\le 255.
```

La desigualdad es una condición de validez. El desplazamiento proviene de la clave de registro y de la posición, aunque la etiqueta binaria del expansor se llame `password-symbol`.

### 4.5 Determinante en base 511 y coordenada matricial

Los 28 dígitos se empaquetan como un entero en base 511, con la primera posición como dígito menos significativo. La matriz opera en $`\mathcal R=\mathbb Z/(2^{256})\mathbb Z`$.

```math
\Delta_i = \sum_{j=0}^{27} d_{i,j}\,511^j,\qquad
0\le\Delta_i<511^{28}<512^{28}=2^{252}<2^{256}.
```

El expansor produce $`V_i=E_{\mu_i}(\mathsf a(\texttt{implicit-matrix}),104)`$. Se leen tres palabras consecutivas de 32 octetos. Los últimos ocho octetos del material generado quedan fuera de las tres entradas. Se fija el bit menos significativo de la primera entrada.

```math
\begin{aligned}
a_i&=\mathrm{Int}(V_i[0:32])\mathbin{\mathrm{OR}}1,\\
b_i&=\mathrm{Int}(V_i[32:64]),\\
c_i&=\mathrm{Int}(V_i[64:96]).
\end{aligned}
```

Como $`a_i`$ es impar, $`\gcd(a_i,2^{256})=1`$ y existe $`a_i^{-1}`$ en $`\mathcal R`$. La matriz implícita y la coordenada que satisface la ecuación del determinante son

```math
\begin{aligned}
\mathcal M_i&=\begin{pmatrix}a_i&b_i\\ c_i&\zeta_i\end{pmatrix},\\
a_i\zeta_i-b_i c_i&\equiv \Delta_i\pmod{2^{256}},\\
\zeta_i&=\bigl((\Delta_i+b_i c_i)a_i^{-1}\bigr)\bmod 2^{256},\\
Z_i&=\mathrm{BE}_{32}(\zeta_i).
\end{aligned}
```

La multiplicación por $`a_i^{-1}`$ y la traslación son biyectivas en $`\mathcal R`$. El estado encadenado vuelve a derivar $`a_i,b_i,c_i`$ para cada bloque. El dato que se transmite procede de $`\zeta_i`$, con la difusión de la sección siguiente. El lector resuelve $`\Delta_i=(a_i\zeta_i-b_i c_i)\bmod 2^{256}`$ y toma su representante canónico. La cota anterior permite recuperar exactamente el entero empaquetado.

La expansión inversa inicializa $`Q_0=\Delta_i`$ y calcula

```math
d_{i,j}=Q_j\bmod 511,\qquad
Q_{j+1}=\left\lfloor Q_j/511\right\rfloor,\qquad j=0,\ldots,27 .
```

Se exige $`Q_{28}=0`$ y se aplica la resta posicional de la sección 4.4. La comprobación de rango descarta coordenadas cuyo determinante o cuyos índices sean incompatibles con la codificación.

### 4.6 Difusión reversible de la coordenada

El material de difusión tiene su propio dominio binario. La secuencia ASCII `det-v2-veil` es un literal en los octetos autenticados indirectamente por el formato actual y se conserva exactamente al reproducir sus vectores. La derivación recibe $`\delta_i`$ como argumento de dominio.

```math
\eta_i=H_{256}\!\left(k,\mathsf a(\texttt{det-v2-veil})\Vert\delta_i
  \Vert\mathrm{BE}_{1}(m)\Vert\mathrm{BE}_{16}(i)\Vert\mathrm{BE}_{2}(w)\right).
```

En cada ronda $`t\in\{0,\dots,11\}`$ se generan dos palabras de 225 octetos, identificadas por $`\phi=0`$ y $`\phi=1`$. Cada palabra contiene una constante inicial seguida de 32 grupos de siete octetos. Cada grupo contiene una máscara de un octeto y seis octetos de los que salen doce nibbles en el orden de la sección 4.3.

```math
\begin{aligned}
V_{t,\phi}
  &=E_{\eta_i}\!\left(\mathsf a(\texttt{round})\Vert\mathrm{BE}_{2}(t)
      \Vert\mathrm{BE}_{1}(\phi),\,1+7w\right),\\
\gamma_{t,\phi}&=V_{t,\phi}[0],\qquad
\lambda_{t,\phi,j}=V_{t,\phi}[1+7j],\\
\boldsymbol b_{t,\phi,j}&=\mathrm{nib}\!\left(V_{t,\phi}[2+7j:8+7j]\right),\qquad
\Psi_{t,\phi,j}=\Pi_{\boldsymbol b_{t,\phi,j}},\\
\rho_t&=\mathrm{Int}\!\left(
   E_{\eta_i}(\mathsf a(\texttt{rotate})\Vert\mathrm{BE}_{2}(t),2)\right)\bmod w .
\end{aligned}
```

Para una palabra $`X`$ de $`w`$ octetos, la primera pasada barre de $`0`$ a $`w-1`$ y usa el octeto ya producido a la izquierda.

```math
\begin{aligned}
U_{-1}&=\gamma_{t,0},\\
U_j&=\Psi_{t,0,j}\!\left((X[j]+U_{j-1}+\lambda_{t,0,j}+j+t)\bmod 256\right),
       \qquad j=0,\ldots,w-1 .
\end{aligned}
```

La segunda pasada barre de $`w-1`$ a $`0`$ y usa el octeto ya producido a la derecha.

```math
\begin{aligned}
V_w&=\gamma_{t,1},\\
V_j&=\Psi_{t,1,j}\!\left((U_j+V_{j+1}+\lambda_{t,1,j}+w-1-j+t)\bmod 256\right),
       \qquad j=w-1,\ldots,0 .
\end{aligned}
```

La salida de la ronda es la rotación circular a la izquierda $`X'[j]=V_{(j+\rho_t)\bmod w}`$. Con $`X^{(0)}=Z_i`$, la composición para $`t=0,\dots,11`$ da $`C_i=X^{(12)}`$. Las dos pasadas y la rotación se repiten con material nuevo para cada ronda.

Para invertir la ronda primero se desrota $`V_j=X'[(j-\rho_t)\bmod w]`$. Las dependencias se leen de la salida de cada pasada, lo que permite despejar el octeto de entrada con una sustitución inversa y una resta modular.

```math
\begin{aligned}
U_j&=\bigl(\Psi_{t,1,j}^{-1}(V_j)-V_{j+1}-\lambda_{t,1,j}-(w-1-j)-t\bigr)\bmod 256,
       & V_w&=\gamma_{t,1},\\
X[j]&=\bigl(\Psi_{t,0,j}^{-1}(U_j)-U_{j-1}-\lambda_{t,0,j}-j-t\bigr)\bmod 256,
       & U_{-1}&=\gamma_{t,0}.
\end{aligned}
```

El descifrado repite estos pasos para $`t=11`$ hasta $`0`$. Recuperado $`Z_i`$, aplica el determinante inverso, la expansión de base 511 y el alfabeto inverso de la suma, y después actualiza $`\Gamma_i`$ usando $`C_i`$. Así termina el bloque y se puede proceder al siguiente.

### 4.7 Transformación del registro completo

Se procesa el cuerpo de entrada en bloques $`X_0,\ldots,X_{g-1}`$, de 28 octetos. La aplicación concatena $`C_0\Vert\cdots\Vert C_{g-1}`$. Para un $`k,N,v`$ fijos, la función del registro es inyectiva de $`\mathcal B^{28g}`$ hacia $`\mathcal B^{32g}`$ y tiene inversa sobre su imagen. En cada bloque, la biyección de sustitución por posición, la suma íntegra y el empaquetado son recuperables. La parte matricial es una biyección modular y cada ronda de difusión tiene inversa. Por inducción, el inverso deriva en el bloque $`i`$ el mismo estado $`\Gamma_i`$ que el directo y recupera $`X_i`$.

La versión C/OpenSSL implementa los mismos tamaños, HMAC, conversiones enteras y estados que Python. El cargador realiza comprobaciones de ABI y equivalencia antes de aceptar el acelerador. Sobre código fuente, Python es el motor de respaldo. La distribución pasa la verificación de empaquetado con el motor nativo activo. [Implementación C](native/ampc_native.c) · [Referencia Python](src/ampc_studio/algorithm.py)

## 5. Feistel de archivo completo

Sea $`h=s_B/2`$ el número de octetos por mitad. Se divide $`S=L_0\Vert R_0`$ con $`L_0,R_0\in\mathcal B^h`$. La función de ronda toma como entrada **la mitad completa**. En cada bloque de máscara se incluyen el tamaño $`h`$, el índice de ronda $`t`$ y el contador $`a`$. Las rondas se numeran de cero a seis y el contador de cada ronda empieza en cero.

```math
\begin{aligned}
D_W&=\mathsf a(\texttt{AMPC6/qIND/round}),\\
G_{h,t}(R,a)&=H_{512}\!\left(K_W,\,
 D_W\Vert\mathrm{BE}_{8}(h)\Vert\mathrm{BE}_{1}(t)\Vert R\Vert\mathrm{BE}_{8}(a)\right),\\
F_{h,t}(R)&=\mathrm{pref}_{h}\!\left(\big\Vert_{a=0}^{\lceil h/64\rceil-1}G_{h,t}(R,a)\right).
\end{aligned}
```

El contador tiene ocho octetos. Cada HMAC produce 64 octetos y se trunca la concatenación al tamaño de una mitad. El HMAC del contador $`a`$ depende también de los octetos de $`R`$ situados fuera del segmento en que se aplica su máscara.

```math
(L_{t+1},R_{t+1})=(R_t,\ L_t\oplus F_{h,t}(R_t)),\qquad t=0,\ldots,6 .
```

Se serializa $`Y=L_7\Vert R_7`$. Para descifrar, se separa $`Y`$ en esas dos mitades y se usa

```math
(L_t,R_t)=(R_{t+1}\oplus F_{h,t}(L_{t+1}),\ L_{t+1}),\qquad t=6,\ldots,0 .
```

La inversa sigue de $`(A\oplus B)\oplus B=A`$. La transformación es una permutación sobre $`\mathcal B^{2h}`$ para cada $`h`$ y cada $`K_W`$ fijos.

La implementación [`wide.py`](src/ampc_studio/wide.py) actualiza una mitad del archivo privado de trabajo por ronda y representa los intercambios mediante dos desplazamientos. Reutiliza el estado de HMAC después de consumir el dominio y la mitad fija, clonándolo para añadir cada contador. Procesa trozos de 64 KiB. Tras siete rondas, el archivo de trabajo contiene físicamente $`R_7\Vert L_7`$. El escritor emite primero su mitad de desplazamiento $`h`$ y después la de desplazamiento cero, de modo que el orden público es $`L_7\Vert R_7`$. El lector coloca las mitades en los mismos desplazamientos antes de invertir. La inversión vuelve a dejar $`S`$ en su orden original.

## 6. Etiquetas y operaciones completas

### 6.1 Prefijo, etiquetas y orden de octetos

El prefijo público es $`Q=H\Vert T_H\Vert\mathrm{BE}_8(s_B)`$. Para el contenido original $`P`$ y el cuerpo permutado $`Y`$, la etiqueta $`T_M`$ vincula ambas representaciones y la longitud exacta original. La etiqueta de envoltura $`T_V`$ cubre la representación que recibe el lector, incluida $`T_M`$.

```math
\begin{aligned}
Q&=H\Vert T_H\Vert\mathrm{BE}_8(s_B),\\
T_M&=H_{512}\!\left(K_M,D\Vert\mathsf a(\texttt{content})\Vert
 P\Vert Q\Vert Y\Vert\mathrm{BE}_8(n)\right),\\
T_V&=H_{512}\!\left(K_V,D\Vert\mathsf a(\texttt{envelope})\Vert
 Q\Vert Y\Vert T_M\right),\\
\mathsf C&=Q\Vert Y\Vert T_M\Vert T_V.
\end{aligned}
```

El orden en $`T_M`$ es significativo. $`P`$ se consume primero conforme se leen los fragmentos. Luego se añaden $`Q`$ y $`Y`$ y al final $`\mathrm{BE}_8(n)`$. $`T_V`$ se evalúa sobre los mismos octetos públicos en su orden de serialización. El resumen SHA-256 del manifiesto se calcula independientemente sobre $`P`$.

| Intervalo $`[a,b)`$ | Tamaño | Contenido en $`\mathsf C`$ |
| --- | ---: | --- |
| $`[0,84)`$ | 84 | Cabecera $`H`$ |
| $`[84,116)`$ | 32 | $`T_H`$ |
| $`[116,124)`$ | 8 | $`\mathrm{BE}_8(s_B)`$ |
| $`[124,124+s_B)`$ | $`s_B`$ | $`Y=L_7\Vert R_7`$ |
| $`[124+s_B,188+s_B)`$ | 64 | $`T_M`$ |
| $`[188+s_B,252+s_B)`$ | 64 | $`T_V`$ |

### 6.2 Cifrado

1. Generar $`K`$ con el sistema y guardar o confirmar su representación hexadecimal. Abrir la entrada como archivo regular y reservar un destino temporal seguro.
2. Generar $`s,N,v`$ y serializar $`H`$. Derivar $`K_I,K_W,K_H,K_M,K_V`$ y el material necesario para cada registro.
3. Por cada fragmento de datos, actualizar el resumen SHA-256 del texto claro y el estado de $`T_M`$. Construir `REC6` con tipo 1, rellenar, aplicar AMPC v5 con $`\kappa_r`$ y escribir su longitud y coordenadas en el archivo de trabajo.
4. Escribir el manifiesto con tipo 2 e índice $`q`$, aplicando el mismo encuadre. Añadir los 256 octetos aleatorios de final de cuerpo. Obtener $`s_B`$.
5. Permutar el cuerpo completo con las siete rondas de archivo y serializar $`Y`$. Construir $`Q`$ a partir de $`H`$, $`T_H`$ y $`s_B`$.
6. Escribir $`Q`$ y $`Y`$. Actualizar los estados HMAC en el orden de la sección 6.1 y escribir $`T_M`$ y $`T_V`$.
7. Verificar que la entrada siga correspondiendo al archivo abierto y publicar el resultado completo de forma atómica.

### 6.3 Recuperación y verificación

1. Leer exactamente 84 octetos. Comprobar la firma, la versión, los tres identificadores, el conjunto permitido para $`c`$ y el campo reservado. Reconstruir las llaves con la clave hexadecimal del usuario.
2. Leer y comparar $`T_H`$. Leer $`s_B`$ como entero de ocho octetos. Exigir $`s_B\ge360`$ y $`s_B\equiv0\pmod{8}`$. Aplicar los presupuestos del contenedor y del resultado antes de recorrer el cuerpo.
3. Leer $`s_B`$ octetos de $`Y`$ y las dos etiquetas completas. Exigir fin de archivo exacto. Comparar $`T_V`$ por medio de `hmac.compare_digest`. La aplicación inicia la permutación inversa después de autenticar esa envoltura.
4. Invertir Feistel en el archivo de trabajo. Limitar el recorrido de registros a los primeros $`s_B-256`$ octetos de $`S`$. Leer cada longitud de ocho octetos y exigir un múltiplo positivo de 32, contenido dentro del cuerpo y del tamaño máximo de carga permitido. Reconstruir $`\kappa_r`$ y recuperar sus bloques con la inversa del núcleo.
5. Comprobar `REC6`, el tipo, los campos de cero, la longitud de carga y su correspondencia exacta con $`f(\ell)`$. Para tipo 1, exigir $`\ell>0`$, $`\ell\le c`$ y que un fragmento corto sea el último de datos. Acumular $`P`$, $`n`$, $`q`$, $`\mathrm{SHA256}(P)`$ y el estado de $`T_M`$. Se escriben los octetos de $`P`$ en posiciones privadas de trabajo que el lector de registros ya ha superado.
6. Exigir que el único tipo 2 cierre la región de registros. Comparar sus 48 octetos con los campos calculados del manifiesto. Completar $`T_M`$ en el orden que fija la sección 6.1. Si la entrada admite búsqueda, la implementación recorre de nuevo $`Y`$ en la fuente. En una entrada secuencial lo obtiene de un búfer temporal del cuerpo cifrado capturado durante la primera lectura.
7. Entregar $`P`$ al destino después de comparar $`T_M`$ correctamente. En el servicio de archivos, comprobar otra vez la estabilidad de la entrada y completar la publicación atómica. En `verify`, enviar $`P`$ a un sumidero de descarte. En caso de error, cancelar la publicación y retirar los temporales del trabajo.

`inspect` sigue únicamente la lectura y validación estructural de $`H`$, de modo que su salida marca `authenticated: false`. Tanto `decrypt` como `verify` recorren el algoritmo completo y requieren la clave de recuperación.

## 7. Correctitud y alcance criptográfico

### 7.1 Identidad de recuperación

Sean $`\omega`$ las tiradas de cabecera y relleno, y $`K`$ una raíz válida. Para una entrada dentro de los límites, con lectura y escritura completas, se obtiene la identidad

```math
\mathsf{Dec}_K\bigl(\mathsf{Enc}_K(P;\omega)\bigr)=P .
```

La demostración sigue la estructura serializada.

1. El escritor y el lector comparten $`H`$. Las mismas entradas HMAC producen las mismas claves. El primer término $`T_H`$ y la etiqueta $`T_V`$ corresponden exactamente a los octetos consumidos.
2. Las siete inversas Feistel en orden decreciente recuperan $`S`$. Los prefijos de longitud de $`S`$ determinan las fronteras de $`J_r`$, y el lector usa el mismo índice $`r`$ para obtener $`\kappa_r`$.
3. En cada registro, $`\Gamma_0`$ coincide. Si coincide $`\Gamma_i`$, ambos sentidos obtienen el mismo $`\delta_i`$ y el mismo material de difusión. Deshacer las rondas recupera $`\zeta_i`$. La ecuación modular recupera $`\Delta_i`$ en su rango original, y el cociente y resto en base 511 recuperan todos los $`d_{i,j}`$. La resta y la permutación recuperan $`X_i[j]`$. La lectura de $`C_i`$ actualiza $`\Gamma_{i+1}`$ de la misma manera en los dos sentidos.
4. Las longitudes de los registros devuelven exactamente sus cargas, ya que el relleno va después de los octetos contados. La suma de longitudes, el número de registros y SHA-256 reproducen $`M`$. Se recupera el mismo $`P`$ y la misma entrada de $`T_M`$.
5. Con las etiquetas y la estructura válidas se entrega la concatenación de los registros de datos. El caso $`P=\epsilon`$ recorre el mismo proceso con un solo registro de manifiesto.

Esta identidad establece la recuperación incluso con distintos rellenos $`\omega`$ y con los dos motores. Las propiedades de seguridad requieren un modelo de observación y de acceso distinto del de correctitud.

### 7.2 Confidencialidad en un modelo ideal

La forma visible del contenedor es $`(H,s_B,L)`$ y incluye el tamaño de fragmento, los identificadores y los campos aleatorios de cabecera. Dos mensajes de igual longitud procesados con el mismo $`c`$ tienen la misma forma en longitud. La comparación criptográfica de confidencialidad se formula entre mensajes de igual longitud y acceso a los mismos metadatos.

Un argumento de juegos para un reto **clásico** separa las hipótesis de las consecuencias. Primero se sustituye la derivación de claves por evaluaciones ideales independientes con cabeceras únicas. Después se sustituye la transformación de archivo bajo $`K_W`$ por una permutación uniforme independiente del texto interior y se sustituyen las funciones de etiqueta por funciones aleatorias con sus longitudes respectivas. En ese juego, para un $`S`$ fijo e independiente de la permutación $`\pi`$, y para cualquier $`y\in\mathcal B^{s_B}`$,

```math
\Pr[\pi(S)=y]=256^{-s_B}.
```

La igualdad también vale al promediar sobre la distribución de $`S`$. Las etiquetas de las entradas nuevas tienen la distribución inducida por sus funciones aleatorias separadas. Así, en el juego ideal, dos retos de igual longitud tienen la misma distribución pública condicionada a la forma. En una comparación con la implementación, la ventaja se acota por la suma de las ventajas de sustituir la derivación, la permutación ancha y las funciones de etiqueta, más la probabilidad de repetir cabecera. Si los 64 octetos aleatorios de la cabecera se modelan como uniformes e independientes, esa última probabilidad queda acotada para $`q_E`$ cifrados por $`\binom{q_E}{2}/2^{512}`$. La aplicación genera además una raíz aleatoria nueva en cada cifrado.

El razonamiento identifica las condiciones de la reducción. En concreto, la uniformidad de $`Y`$ en el ideal depende de la hipótesis de permutación seudoaleatoria para la construcción ancha. La identidad algebraica de Feistel establece su invertibilidad. El análisis de su seudoaleatoriedad usa las propiedades de las funciones de ronda y el oráculo fijado por el juego. [Luby y Rackoff, construcción de permutaciones seudoaleatorias](https://doi.org/10.1137/0217022)

### 7.3 Integridad y autenticidad

Para una representación nueva $`Q\Vert Y\Vert T_M`$ bajo una clave ideal de envoltura, una etiqueta adivinada coincide con probabilidad $`2^{-512}`$ por intento. En el modelo clásico de etiqueta ideal, $`q_V`$ intentos de falsificación tienen una contribución de hasta $`q_V/2^{512}`$. Esta cota corresponde al juego ideal de la etiqueta. La raíz tiene 256 bits y la evaluación de seguridad del sistema incluye derivación, selección de claves, código y modelo de acceso.

$`T_H`$ protege la validación temprana de $`H`$. $`T_V`$ vincula los octetos del prefijo, el cuerpo y $`T_M`$ antes de invertir Feistel. $`T_M`$ agrega la relación con $`P`$ y $`n`$ después de invertir y validar los registros. El manifiesto SHA-256 comprueba la coherencia interna de los datos recuperados. Volver a presentar el mismo contenedor válido se considera una repetición, y la aplicación permite volver a verificarlo.

### 7.4 Consultas cuánticas y medidas estadísticas

Un modelo de consultas clásicas con un adversario que calcula en un computador cuántico se distingue de un modelo **Q2**, donde se permiten consultas coherentes. Para entradas y salidas de tamaño fijo, una extensión usual de una función clásica $`f`$ a un oráculo reversible es

```math
U_f\!:\ \sum_x\alpha_x\lvert x,z\rangle
\longmapsto
\sum_x\alpha_x\lvert x,z\oplus f(x)\rangle .
```

Un modelo para AMPCPRO6 debe fijar cómo se elige la clave secreta, cómo se muestrean $`s,N,v`$ y los rellenos por consulta, qué longitudes entran en superposición, la representación del rechazo y las capacidades del oráculo de descifrado. También debe distinguir las consultas en superposición de un reto que contiene una superposición de mensajes. La sección 7.2 establece una implicación para retos clásicos bajo hipótesis expresas. Una afirmación Q2 para el contenedor exacto corresponde a una reducción bajo el juego cuántico elegido, incluidas las propiedades cuánticas de las primitivas y la composición con el etiquetado. [Boneh y Zhandry, seguridad con consultas cuánticas](https://eprint.iacr.org/2013/088) · [Gagliardoni, Hülsing y Schaffner, indistinguibilidad cuántica](https://eprint.iacr.org/2015/355)

Una medición de entropía empírica por octeto, $`\widehat H=-\sum_{b:\hat p_b>0}\hat p_b\log_2\hat p_b`$, describe el histograma de la muestra. Su máximo es 8 bits para ese histograma. La dependencia entre posiciones y la ventaja de un adversario con consultas son magnitudes diferentes. Las pruebas publicadas miden reversibilidad, rechazo, concordancia entre implementaciones y funcionamiento del producto.

## 8. Trazado y límites operativos

### Interfaz, privacidad y animación

El servidor entrega los archivos estáticos en `127.0.0.1`, con un puerto local elegido al iniciar. Una sesión usa un token aleatorio de 32 octetos, separado de las claves de cifrado. El navegador lo recibe en el fragmento de la URL y lo envía a la API mediante el encabezado de sesión. El servidor comprueba el host, el origen y el token, limita las solicitudes en paralelo y admite un trabajo por sesión. Los resultados se descargan después de terminar la operación. El usuario puede cancelar, limpiar o cerrar la sesión. Los resultados inactivos y las claves pendientes tienen plazos de expiración.

[`trace.py`](src/ampc_studio/trace.py) toma los bloques efectivamente producidos por el motor. Para un bloque seleccionado, reconstruye $`\Gamma_i`$, $`\delta_i`$, el alfabeto de cada una de sus 28 posiciones, la suma, la base 511, las entradas de la matriz y las dos pasadas y rotación de cada ronda. Comprueba que la reconstrucción coincida con los octetos reales antes de enviarla al navegador. Registra el prefijo trazable de hasta 10 MiB de registros codificados y conserva muestras de 128 octetos por mitad de archivo para cada estado Feistel. La posición pública de un octeto a desplazamiento físico $`p`$ del cuerpo, tras el intercambio final, es $`124+((p+h)\bmod s_B)`$. Para una coordenada que cruza $`h`$ la presentación señala las dos posiciones de inicio.

La traza de cifrado puede mostrar bloques a medida que se procesan. La traza de recuperación se entrega únicamente al finalizar la comprobación completa y autenticada. El estado de la animación maneja fragmentos del archivo y claves interiores de registros en memoria, por lo que pertenece a la sesión privada. Al fallar, cancelar, limpiar o caducar el trabajo, la sesión retira esa traza. La aplicación cierra las conexiones durante el cierre y después limpia el espacio de trabajo.

La aplicación cifra las copias temporales que contienen datos legibles con claves efímeras en memoria y máscaras por página derivadas con SHAKE256. Conserva un bloqueo por carpeta de trabajo y retira carpetas abandonadas al iniciar otra operación. En Linux con una tabla de conexiones disponible, el servidor solo admite conexiones de la cuenta que inició la sesión o de `root`. En WSL 1 se mantiene la autenticación por token de sesión, host y origen.

### Límites e implementación

- La CLI y el servicio admiten hasta 1 GiB de contenido y 2 GiB para el contenedor, con verificación de presupuesto de lectura y espacio libre.
- La interfaz admite cargas de hasta 128 MiB y usa un presupuesto de trabajo de 256 MiB. Para cifrar un archivo de $`n`$ octetos exige $`n+2L(n;c)\le256\cdot2^{20}`$, además del límite de carga.
- Feistel usa un archivo de trabajo con acceso aleatorio. Cada ronda recorre la mitad fija para inicializar HMAC y la mitad que actualiza en trozos, de modo que el coste es lineal en $`s_B`$ para siete rondas fijas. El núcleo tiene trabajo constante por bloque, con modularidad de 256 bits y doce rondas fijas, y mantiene su cadena por registro.
- El servicio escribe mediante una salida temporal privada. La publicación atómica comprueba el estado de la entrada, los permisos, la colisión del destino y la identidad de archivo. El aislamiento presupone el sistema operativo y la cuenta local del usuario.

## 9. Vector académico reproducible

Entrada $`P=\mathtt{414d50430a}`$ y raíz de prueba $`K=\mathtt{00010203\ldots1f}`$. Se fija $`c=65\,536`$. Para este único vector, la llamada de índice $`j`$ al generador de octetos, contando desde cero, devuelve en su posición $`i`$ el valor $`(17j+i)\bmod256`$. Las llamadas de cabecera y relleno solicitan, en orden, $`16,16,32,7,20,256`$ octetos. La raíz y esas tiradas son públicas y se usan exclusivamente para reproducir el ejemplo.

```text
|P|                  5
q                    1
|S|                  400
|C|                  652
BE8(|S|)             0000000000000190
Primer bloque v5     52454336010000000000000000000005414d50430a33343536373839
Determinante         0b4fc678c592572d2fe058f39324e740388179d20a6402e48ad0be924018011e
Coordenada inicial   5698def1f23873559ea6fb66238ff0519a02796045915e7c1c1c254c41686a8c
Coordenada tras v5   cfbcaa22a9fd5fc564db4c4bf70cee155753a73642a79b0e404b1f71c1a18e87
T_H                  fa270c7cb6570ceb5a1e019acdd912591e4268e173b85735440963adf424ec19
SHA-256(S)           b4cdc2c5fcdf60b8b595ab53d62b983d9380615d18e77d1623c2b2b086e75029
SHA-256(Y)           bab2da48946a7565b8c49eaf81c48e6e5e05aba9dff4c2be1f614e87a14e72f3
SHA-256(C)           5a7184acdedef62916d7a913295817b24b8dfbd4807f93e59cfd5db2078fa73d
```

El manifiesto de este vector ocupa tres bloques internos. El cuerpo $`S`$ contiene 40 octetos de registro de datos, 104 de manifiesto y 256 de relleno. $`T_M`$ y $`T_V`$, cada una en una línea de 64 octetos hexadecimales, son

```text
T_M  262dceb587d182beb98b44a9afe32e0b01031ad4165c5e3a1eebc68bfb2c19a167b1d1f278c6c9443264836569673b8449398e8bac31b4cc7b3a359298de97fb
T_V  60e716b790301a006381869ab62573bc19b4c9c8e6f3509400690c5abc5e189763e5cb1a34bab374eb1781def2915ed392bfb076736565d770db6deb7dc86007
```

Tras instalar el proyecto, se puede copiar este ejemplo a una sesión de Python. La sustitución temporal del generador se encierra en el bloque del vector. Solo se manipula la entrada sintética en memoria.

```python
from hashlib import sha256
from io import BytesIO
from itertools import count
from unittest.mock import patch

from ampc_studio import format6

plaintext = bytes.fromhex("414d50430a")
key_hex = bytes(range(32)).hex()
draws = count()


def fixture_bytes(length: int) -> bytes:
    draw = next(draws)
    return bytes((17 * draw + index) % 256 for index in range(length))


sealed = BytesIO()
with (
    patch.object(format6.secrets, "token_hex", return_value=key_hex),
    patch.object(format6.secrets, "token_bytes", side_effect=fixture_bytes),
):
    format6.encrypt_stream(
        BytesIO(plaintext), sealed, format6.RecoveryKey(), total_bytes=len(plaintext)
    )

blob = sealed.getvalue()
assert len(blob) == 652
assert sha256(blob).hexdigest() == "5a7184acdedef62916d7a913295817b24b8dfbd4807f93e59cfd5db2078fa73d"
restored = BytesIO()
result = format6.decrypt_stream(BytesIO(blob), restored, key_hex, total_bytes=len(blob))
assert result["authenticated"] and restored.getvalue() == plaintext
```

## 10. Construcción y comprobación

### Código y pruebas

El repositorio contiene el código utilizado por la aplicación, su acelerador en C, los recursos de la interfaz y los procedimientos que generan los ejecutables. Instala desde la raíz con Python 3.12 o posterior. El núcleo de referencia usa la biblioteca estándar.

```sh
python -m pip install -e .
ampc-studio doctor --json
ampc-studio gui
python -m pip install -r requirements-test.txt
python -m pytest -q -m "not browser"
```

Las pruebas de navegador se activan al definir `AMPC_CHROMIUM_EXECUTABLE` como la ruta al binario de Chromium y ejecutar `python -m pytest -q -m browser`. La prueba matemática independiente del contenedor puede ejecutarse con `python -m tools.audit_container --output validacion-contenedor.json` desde la raíz después de instalar el proyecto. Comprueba el HMAC del caso 1, un Feistel independiente, la cabecera y las etiquetas, la recuperación y el trato de entradas dañadas. [RFC 4231, vectores de HMAC-SHA-2](https://www.rfc-editor.org/rfc/rfc4231)

### Compilar los paquetes portables

Compila en el sistema de destino x86-64. La construcción validada usó CPython 3.13.18 de Astral del 1 de diciembre de 2026, PyInstaller 6.22.3, Zig 0.17.1 y OpenSSL 3.5.10. Toma `PYTHON.json` y `licenses/` del archivo `full` de la plataforma correspondiente. La raíz del SDK de OpenSSL contiene `include/openssl/`, `LICENSE.txt` y `bin/libcrypto-3-x64.dll` en Windows o `lib/libcrypto.so.3` en Linux. En Windows, usa la subcarpeta `Library` del SDK con su licencia. En Linux, prepara GNU binutils en `PATH` y un entorno glibc 2.31 para la compatibilidad comprobada. [Distribución de CPython](https://github.com/astral-sh/python-build-standalone/releases/tag/20261201) · [Compatibilidad de PyInstaller en GNU/Linux](https://pyinstaller.org/en/stable/usage.html#making-gnu-linux-apps-forward-compatible)

| Archivo de SDK de conda-forge | SHA-256 |
| --- | --- |
| `win-64/openssl-3.5.10-hcddeb53_0.conda` | `9573f874b2873e225e42fff83afa3c37dadab6d4cdf7b511385dbcaef3248d61` |
| `linux-64/openssl-3.5.10-h781a0a9_0.conda` | `57e4df9df78560e0399ed0c43d13889f9f3196a7d34da00b804dd22477dbf735` |

**Windows PowerShell**

```powershell
python -m venv .venv
$py = '.\.venv\Scripts\python.exe'
& $py -m pip install -r requirements-build.txt
& $py tools/build_application.py --openssl-root 'C:\SDK\OpenSSL\Library' --python-notices 'C:\SDK\CPython' --output dist/windows-x64
& $py tools/verify_release.py --executable dist/windows-x64/ampc-studio.exe --output dist/windows-validation.json
& $py tools/package_release.py --bundle dist/windows-x64 --validation dist/windows-validation.json --output dist/release
```

**Linux**

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-build.txt
python tools/build_application.py --openssl-root "$SDK_OPENSSL" --python-notices "$SDK_CPYTHON_NOTICES" --output dist/linux-x86_64
python tools/verify_release.py --executable dist/linux-x86_64/ampc-studio --output dist/linux-validation.json
python tools/package_release.py --bundle dist/linux-x86_64 --validation dist/linux-validation.json --output dist/release
```

En esos comandos, `SDK_OPENSSL` y `SDK_CPYTHON_NOTICES` apuntan a las carpetas preparadas. `verify_release.py` admite `--chromium` para ejecutar el flujo real del navegador cuando Playwright está instalado. `verify_unprivileged.py` comprueba permisos y recuperación con la cuenta `nobody` desde un entorno Linux de prueba aislado. `package_release.py` coteja la huella exacta del runtime con el informe de validación satisfactorio, comprueba los miembros del archivo comprimido y genera el manifiesto interno. Si se firma el ejecutable de Windows, la firma se aplica antes de validar y empaquetar.

### Evidencia de la distribución

La entrega probada el 4 de diciembre de 2026 pasó 31 comprobaciones del ZIP extraído en Windows 11 y 30 del tar.gz extraído en Ubuntu 20.04 bajo WSL, más 10 comprobaciones Linux con la cuenta `nobody`. Ambos motores C recuperaron byte por byte un archivo de 2,8 MB cifrado en la otra plataforma. Las pruebas de navegador recuperaron el archivo original y comprobaron la animación de cifrado en ambos paquetes. Los módulos propios compilados y los cinco recursos de interfaz de ambos paquetes corresponden a este código. [Informe de la distribución](production/VALIDACION.txt) · [SHA-256 de las descargas](production/SHA256SUMS)

**Avisos.** Los paquetes incluyen las licencias y avisos de sus dependencias. Los términos generales de redistribución del código de AMPC Studio siguen pendientes de definición. El ejecutable de Windows de esta distribución se entrega sin firma Authenticode. [Procedencia y avisos](NOTICE.md)
