// AAPCS64. First matching high word; the caller resolves full-width ties.
// x0 midstate, x1 header, w2 first, w3 count, w4 target[7],
// x5 SHA constants, x6 IV, x7 aligned padding vectors.
.arch armv8-a+crypto
.text
.macro pair a,b,c,d,e,f,g,h,k,sched=1,last=0,common=0
    add v12.4s, \a\().4s, \k\().4s
 .if !\common
    add v13.4s, \e\().4s, \k\().4s
 .endif
.if \last
    // Only the E..H half contributes to the most significant target word.
    sha256h2 q1, q0, v12.4s
    sha256h2 q3, q2, v13.4s
.else
    mov v14.16b, v0.16b
    mov v15.16b, v2.16b
.if \sched == 1
    sha256su0 \a\().4s, \b\().4s
    sha256su0 \e\().4s, \f\().4s
.endif
    sha256h q0, q1, v12.4s
 .if \common
    sha256h q2, q3, v12.4s
    sha256h2 q1, q14, v12.4s
    sha256h2 q3, q15, v12.4s
 .else
    sha256h q2, q3, v13.4s
    sha256h2 q1, q14, v12.4s
    sha256h2 q3, q15, v13.4s
 .endif
.if \sched
    sha256su1 \a\().4s, \c\().4s, \d\().4s
    sha256su1 \e\().4s, \g\().4s, \h\().4s
.endif
.endif
.endm
.macro compress2 final=0
 .if \final
    pair v4,v5,v6,v7,v8,v9,v10,v11,v16
    pair v5,v6,v7,v4,v9,v10,v11,v8,v17
 .else
    // Rounds 0..3 are precomputed, but W16..19 still use both nonces.
    sha256su0 v4.4s,v5.4s
    sha256su0 v8.4s,v9.4s
    fmov s12,w9
    fmov s13,w10
    add v2.4s,v0.4s,v13.4s
    add v3.4s,v1.4s,v13.4s
    add v0.4s,v0.4s,v12.4s
    add v1.4s,v1.4s,v12.4s
    sha256su1 v4.4s,v6.4s,v7.4s
    sha256su1 v8.4s,v10.4s,v11.4s
    pair v5,v6,v7,v4,v9,v10,v11,v8,v17,2,0,1
 .endif
    // SU0 is the identity when the four following words are zero.
    pair v6,v7,v4,v5,v10,v11,v8,v9,v18,2,0,1
    pair v7,v4,v5,v6,v11,v8,v9,v10,v19,1,0,1
    pair v4,v5,v6,v7,v8,v9,v10,v11,v20
    pair v5,v6,v7,v4,v9,v10,v11,v8,v21
    pair v6,v7,v4,v5,v10,v11,v8,v9,v22
    pair v7,v4,v5,v6,v11,v8,v9,v10,v23
    pair v4,v5,v6,v7,v8,v9,v10,v11,v24
    pair v5,v6,v7,v4,v9,v10,v11,v8,v25
    pair v6,v7,v4,v5,v10,v11,v8,v9,v26
    pair v7,v4,v5,v6,v11,v8,v9,v10,v27
    pair v4,v5,v6,v7,v8,v9,v10,v11,v28,0
    pair v5,v6,v7,v4,v9,v10,v11,v8,v29,0
    pair v6,v7,v4,v5,v10,v11,v8,v9,v30,0
    pair v7,v4,v5,v6,v11,v8,v9,v10,v31,0,\final
.endm

.p2align 5
.global first_high2
.hidden first_high2
.type first_high2,%function
first_high2:
    stp d8,d9,[sp,#-64]!
    stp d10,d11,[sp,#16]
    stp d12,d13,[sp,#32]
    stp d14,d15,[sp,#48]
    ldp q16,q17,[x5]
    ldp q18,q19,[x5,#32]
    ldp q20,q21,[x5,#64]
    ldp q22,q23,[x5,#96]
    ldp q24,q25,[x5,#128]
    ldp q26,q27,[x5,#160]
    ldp q28,q29,[x5,#192]
    ldp q30,q31,[x5,#224]
    ldr w14,[x6,#28]
    mov w8,#0
    .p2align 5
.Lbatch:
    ldr q4,[x1,#64]
    add w9,w2,w8
    ldp q0,q1,[x0,#32]
    add w10,w9,#1
    rev w9,w9
    ldp q5,q7,[x7]
    rev32 v4.16b,v4.16b
    rev w10,w10
    movi v6.4s,#0
    mov v8.16b,v4.16b
    mov v4.s[3],w9
    mov v8.s[3],w10
    mov v9.16b,v5.16b
    mov v10.16b,v6.16b
    mov v11.16b,v7.16b
    compress2 0
    ldp q12,q13,[x0]
    ldr q6,[x7]
    ldr q7,[x7,#32]
    add v4.4s,v0.4s,v12.4s
    add v5.4s,v1.4s,v13.4s
    add v8.4s,v2.4s,v12.4s
    add v9.4s,v3.4s,v13.4s
    ldp q0,q1,[x6]
    mov v10.16b,v6.16b
    mov v11.16b,v7.16b
    mov v2.16b,v0.16b
    mov v3.16b,v1.16b
    compress2 1
    umov w9,v1.s[3]
    umov w10,v3.s[3]
    add w9,w9,w14
    add w10,w10,w14
    rev w9,w9
    rev w10,w10
    cmp w9,w4
    b.ls .Lreturn
    add w8,w8,#1
    cmp w8,w3
    b.hs .Lreturn
    cmp w10,w4
    b.ls .Lreturn
    add w8,w8,#1
    cmp w8,w3
    b.lo .Lbatch
.Lreturn:
    mov w0,w8
    ldp d10,d11,[sp,#16]
    ldp d12,d13,[sp,#32]
    ldp d14,d15,[sp,#48]
    ldp d8,d9,[sp],#64
    ret
.size first_high2,.-first_high2
.section .note.GNU-stack,"",%progbits
