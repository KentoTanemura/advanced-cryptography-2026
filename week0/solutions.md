# Week 0「有限体と楕円曲線」演習解答

対象: week0/slide.pdf の演習 1〜4

## 演習 1

### 1. 減算と除算を逆元に注目して説明

法 $n$ の剰余環では、加法逆元を使って減算を定義する。

$$
a-b \equiv a+(-b) \pmod n.
$$

ここで $-b$ は $b+(-b)\equiv0\pmod n$ を満たす元である。

除算は乗法逆元を使って

$$
a\div b \equiv ab^{-1}\pmod n
$$

と定義する。$b^{-1}$ は

$$
bb^{-1}\equiv1\pmod n
$$

を満たす元である。逆元が存在する必要十分条件は

$$
\gcd(b,n)=1
$$

である。特に $n=p$ が素数なら、$b\not\equiv0\pmod p$ であるすべての $b$ に逆元があるので、

$$
\mathbb F_p=\mathbb Z/p\mathbb Z
$$

は体になる。分母が $0$ の除算は定義されない。

### 2. 拡張ユークリッド法と実装

拡張ユークリッド法は、最大公約数 $g=\gcd(a,b)$ と同時に、Bézout 係数 $x,y$ を求めるアルゴリズムである。

$$
ax+by=g
$$

$g=1$ の場合、この式を法 $b$ で見ると

$$
ax\equiv1\pmod b
$$

なので、$x\bmod b$ が $a^{-1}$ になる。算術演算モデルでは $O(\log\min(|a|,|b|))$ 回程度の除算で終了する。

実装は [extended_euclid.py](./extended_euclid.py) に置いた。主要部分は次のとおり。

    def extended_gcd(a: int, b: int) -> tuple[int, int, int]:
        old_r, r = abs(a), abs(b)
        old_s, s = 1, 0
        old_t, t = 0, 1

        while r != 0:
            q = old_r // r
            old_r, r = r, old_r - q * r
            old_s, s = s, old_s - q * s
            old_t, t = t, old_t - q * t

        x = old_s if a >= 0 else -old_s
        y = old_t if b >= 0 else -old_t
        return old_r, x, y

各反復で、現在の余りを元の $a,b$ の整数係数による線形結合として保つ。余りが $0$ になったとき、直前の余りと係数が $g,x,y$ である。

### 3. $3-2\pmod5$

$2$ の加法逆元は $3$ である。したがって、

$$
3-2\equiv3+3\equiv6\equiv\boxed{1}\pmod5.
$$

### 4. $3\div2\pmod5$

$2^{-1}\equiv3\pmod5$ なので、

$$
3\div2
\equiv3\cdot2^{-1}
\equiv3\cdot3
\equiv9
\equiv\boxed{4}\pmod5.
$$

確認すると $2\cdot4=8\equiv3\pmod5$ である。

### 5. $(7\times5)^{-1}\bmod13$

$$
7\times5=35\equiv9\pmod{13}.
$$

また $9\cdot3=27\equiv1\pmod{13}$ なので、

$$
(7\times5)^{-1}
\equiv9^{-1}
\equiv\boxed{3}\pmod{13}.
$$

拡張ユークリッド法でも

$$
1=3\cdot35-8\cdot13
$$

が得られ、$35^{-1}\equiv3\pmod{13}$ と分かる。

## 演習 2

### 1. $\mathbb F_2$ で 10110101 - 0110110

右の列を 8 ビットにそろえると 00110110 である。標数 2 では $-a=a$ なので、減算は加算と同じであり、係数ごとの XOR になる。

      10110101
    ⊕ 00110110
      --------
      10000011

したがって答えは

$$
\boxed{\mathtt{10000011}}
$$

である。

### 2. $\mathbb F_{2^8}$ で 10110101 - 0110110

$\mathbb F_{2^8}$ も標数 2 なので、加法・減法は係数ベクトルの XOR である。この計算では多項式乗算をしないため、法に使う 8 次既約多項式による簡約も発生しない。

$$
\boxed{\mathtt{10000011}}
$$

### 3. $\mathbb F_{2^3}$ を作る別の既約多項式

$$
\boxed{f(x)=x^3+x^2+1}
$$

を選べる。3 次多項式が $\mathbb F_2$ 上で可約なら、1 次因子、すなわち $\mathbb F_2$ 内の根を持つ。ところが

$$
f(0)=1,\qquad
f(1)=1+1+1=1
\quad\text{in }\mathbb F_2
$$

であり、根を持たない。よって $f(x)$ は既約である。したがって

$$
\mathbb F_{2^3}
\cong
\mathbb F_2[x]/(x^3+x^2+1)
$$

と構成できる。

## 演習 3

### 1. 離散対数問題以外の安全性仮定を 2 つ

#### (a) 整数因数分解問題

大きな素数 $p,q$ の積 $N=pq$ だけを与えられたとき、$p,q$ を復元する問題である。RSA 系暗号はこの種の困難性を利用する。

適切に生成された十分大きい半素数に対し、既知の古典アルゴリズムには多項式時間のものがない。NIST の整数因数分解暗号の仕様でも RSA 法 $N$ を 2048 ビット以上としている。

ただし「安全」は証明済みという意味ではなく、現在知られている攻撃と計算資源に対する仮定である。十分大きい量子計算機が実現すれば、Shor のアルゴリズムで多項式時間に解けるため、量子耐性はない。

#### (b) Learning With Errors（LWE）問題

ランダムな $\mathbf a_i\in\mathbb Z_q^n$ と

$$
b_i
=
\langle\mathbf a_i,\mathbf s\rangle+e_i
\pmod q
$$

を多数与えられたとき、小さな誤差 $e_i$ が混じった状態から秘密 $\mathbf s$ を求める問題である。誤差がなければ線形代数で解けるが、誤差によって問題が難しくなる。

適切なパラメータでは、平均的な LWE を効率的に解ければ、GapSVP や SIVP などの最悪ケース格子問題も効率的に解けるという worst-case-to-average-case reduction がある。Regev の元の帰着は量子帰着であり、後にはパラメータ条件の異なる古典帰着も示されている。実際の安全性は次元・法・誤差分布の選択に依存する。

### 2. Baby-step giant-step 法

位数 $n$ の巡回群で

$$
g^x=h
$$

を解く。$m=\lceil\sqrt n\rceil$ とし、$x=im+j$（$0\le i,j<m$）と分解すると、

$$
g^j=h(g^{-m})^i
$$

である。

1. baby step として $g^j$（$0\le j<m$）をハッシュ表に保存する。
2. giant step として $h(g^{-m})^i$（$0\le i<m$）を順に計算する。
3. 両者が一致した $i,j$ から $x=im+j\pmod n$ を得る。

総当たりの $O(n)$ 回に対し、時間 $O(\sqrt n)$、メモリ $O(\sqrt n)$ で解けるため効率的である。

### 3. $5^x\equiv8\pmod{23}$

$$
\begin{aligned}
5^2&\equiv2,\\
5^4&\equiv4,\\
5^6&\equiv5^4\cdot5^2
\equiv4\cdot2
\equiv8
\pmod{23}.
\end{aligned}
$$

よって最小の非負解は

$$
\boxed{x=6}.
$$

さらに $5^{11}\equiv-1\pmod{23}$ なので、$5$ の位数は $22$。したがって整数全体での解は

$$
\boxed{x\equiv6\pmod{22}}
$$

である。

## 演習 4

### 1. ECDLP を効率的に計算するアルゴリズム

Pollard の rho 法を挙げられる。位数 $n$ の素数位数部分群で

$$
Q=xP
$$

を解くとする。擬似ランダムウォークの各状態を

$$
X_i=a_iP+b_iQ
$$

と表し、Floyd 法や distinguished points 法で衝突 $X_i=X_j$ を探す。衝突すると

$$
(a_i-a_j)P
=(b_j-b_i)Q
=(b_j-b_i)xP
$$

なので、分母が $0$ でなければ

$$
x
\equiv
(a_i-a_j)(b_j-b_i)^{-1}
\pmod n
$$

を得る。誕生日パラドックスにより期待時間は $O(\sqrt n)$、基本形のメモリは $O(1)$ である。総当たりの $O(n)$ より速いが、多項式時間アルゴリズムではない。

### 2. スカラー倍算を効率的に計算するアルゴリズム

double-and-add 法（二進法）が使える。$k$ を二進展開し、各ビットについて点の 2 倍算を 1 回、ビットが 1 のときだけ加算を 1 回行う。

    R = O
    T = P
    while k > 0:
        if k is odd:
            R = R + T
        T = 2T
        k = floor(k / 2)
    return R

単純に $P$ を $k$ 回足す方法は $O(k)$ 回の点加算を要するが、double-and-add は $O(\log k)$ 回の群演算で済む。秘密スカラーを扱う実装では、分岐に起因するタイミング漏洩を避けるため Montgomery ladder なども使われる。

### 3. Circom のデフォルト楕円曲線

答えは

$$
\boxed{
\text{BN254}
\quad
\text{（Circom/snarkjs での名前は bn128、別名 alt\_bn128）}
}
$$

である。

ただし厳密には、Circom 自体が楕円曲線の点を使って回路を計算するのではなく、楕円曲線のスカラー体上の算術回路を生成する。コンパイラの --prime オプションの既定値が bn128 で、既定の素数は

$$
\begin{aligned}
p={}&21888242871839275222246405745257275088548364400416034343698204186575808495617
\end{aligned}
$$

すなわち BN254 のスカラー体の位数である。Circom は BLS12-381 など別の素数も選択できるため、「常に BN254 しか使えない」という意味ではない。

### 4. BLS12-381 上の $P=(3,5),Q=(5,3)$ の加算

標準 BLS12-381 G1 は

$$
E:\ y^2=x^3+4
$$

を素体 $\mathbb F_p$ 上で考える曲線である。まず入力点が曲線上にあるか確認する。

点 $P=(3,5)$ について、

$$
y^2=5^2=25,
\qquad
x^3+4=3^3+4=31.
$$

点 $Q=(5,3)$ について、

$$
y^2=3^2=9,
\qquad
x^3+4=5^3+4=129.
$$

BLS12-381 の法 $p$ はこれらよりはるかに大きいので、いずれの左右も法 $p$ で等しくならない。したがって

$$
P\notin E(\mathbb F_p),
\qquad
Q\notin E(\mathbb F_p).
$$

よって、標準 BLS12-381 上の点としての $P+Q$ は

$$
\boxed{\text{定義されない（入力点が曲線上にない）}}
$$

が正しい答えである。

傾き公式だけを機械的に適用すると $\lambda=-1$、形式上は

$$
(x_R,y_R)=(-7,-15)=(p-7,p-15)
$$

が出る。しかし、この座標も $y^2=x^3+4$ を満たさず、BLS12-381 の点加算結果ではない。シミュレータに入力する前に点所属判定を行う必要がある。

この設問で別の玩具曲線を意図していたなら、曲線係数 $a,b$ と法 $p$、およびその曲線上の点を改めて指定する必要がある。

## 参考資料

- [Circom 2 Documentation: Installation](https://docs.circom.io/getting-started/installation/) — --prime の選択肢と既定値 bn128
- [Circom 2 Documentation: Basic Operators](https://docs.circom.io/circom-language/basic-operators/) — 既定素数と有限体演算
- [Circom 2 Documentation: Background in ZK](https://docs.circom.io/background/background/) — 既定素数が BN254 のスカラー体の位数であること
- [RFC 9380, Section 8.8.1](https://www.rfc-editor.org/rfc/rfc9380.html#section-8.8.1) — BLS12-381 G1 の式と法
- [Oded Regev, On Lattices, Learning with Errors, Random Linear Codes, and Cryptography](https://cims.nyu.edu/~regev/papers/qcrypto.pdf) — LWE の worst-case-to-average-case reduction
- [Brakerski et al., Classical Hardness of Learning with Errors](https://arxiv.org/abs/1306.0281) — LWE の古典的な hardness reduction
- [NIST SP 800-56B Rev. 2](https://doi.org/10.6028/NIST.SP.800-56Br2) — 整数因数分解暗号と RSA 法の要件
- [IACR ePrint 2011/008, Computing Elliptic Curve Discrete Logarithms](https://eprint.iacr.org/2011/008) — ECDLP に対する Pollard rho 法
