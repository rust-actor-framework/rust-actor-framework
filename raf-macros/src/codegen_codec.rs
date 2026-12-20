//! Code generation for `#[derive(WireCodec)]` implementing first-class
//! handwritten binary `raf::WireEncode` and `raf::WireDecode` directly over
//! `&mut BytesMut` + `EncodeCtx`/`DecodeCtx` (zero Serde, zero thread-local,
//! single upfront `BytesMut::reserve`, strict `DecodeCtx::enter_nested` bounds).

use std::collections::HashSet;

use proc_macro2::TokenStream;
use quote::{ToTokens, format_ident, quote};
use syn::{
    Data, DeriveInput, Fields, GenericParam, Generics, Ident, Index, LitStr, Path, Type,
    WherePredicate, parse_quote,
};

struct WireCodecAttrs {
    crate_path: Path,
    custom_bounds: Vec<WherePredicate>,
    variable_only: bool,
}

/// Parses optional `#[wire_codec(crate = my_raf, bound = "P: raf::Protocol", variable_only)]` attributes.
fn parse_wire_codec_attrs(input: &DeriveInput) -> syn::Result<WireCodecAttrs> {
    let mut crate_path: Path = parse_quote!(::raf);
    let mut custom_bounds = Vec::new();
    let mut variable_only_opt: Option<bool> = None;
    for attr in &input.attrs {
        if !attr.path().is_ident("wire_codec") {
            continue;
        }
        attr.parse_nested_meta(|meta| {
            if meta.path.is_ident("crate") {
                let value = meta.value()?;
                let path: Path = value.parse()?;
                crate_path = path;
                Ok(())
            } else if meta.path.is_ident("bound") {
                let value = meta.value()?;
                let lit: LitStr = value.parse()?;
                let pred: WherePredicate = lit.parse()?;
                custom_bounds.push(pred);
                Ok(())
            } else if meta.path.is_ident("variable_only") || meta.path.is_ident("recursive") {
                if let Some(prev) = variable_only_opt {
                    return Err(meta.error(if prev {
                        "duplicate #[wire_codec(variable_only / recursive / fixed = false)] option"
                    } else {
                        "conflicting #[wire_codec(...)] options: cannot combine `fixed = true` with `variable_only` / `recursive`"
                    }));
                }
                variable_only_opt = Some(true);
                Ok(())
            } else if meta.path.is_ident("fixed") {
                let value = meta.value()?;
                let lit: syn::LitBool = value.parse()?;
                let next = !lit.value;
                if let Some(prev) = variable_only_opt {
                    return Err(meta.error(if prev == next {
                        "duplicate #[wire_codec(fixed = ...)] / `variable_only` option"
                    } else {
                        "conflicting #[wire_codec(...)] options: cannot combine `fixed = true` with `fixed = false` / `variable_only` / `recursive`"
                    }));
                }
                variable_only_opt = Some(next);
                Ok(())
            } else {
                Err(meta.error(
                    "unsupported #[wire_codec(...)] option; expected `crate = ...`, `bound = \"...\"`, `variable_only`, `recursive`, or `fixed = true|false`",
                ))
            }
        })?;
    }
    Ok(WireCodecAttrs {
        crate_path,
        custom_bounds,
        variable_only: variable_only_opt.unwrap_or(false),
    })
}

fn type_token_idents(ty: &Type) -> HashSet<String> {
    fn walk(stream: TokenStream, out: &mut HashSet<String>) {
        for tt in stream {
            match tt {
                proc_macro2::TokenTree::Ident(id) => {
                    out.insert(id.to_string());
                }
                proc_macro2::TokenTree::Group(g) => walk(g.stream(), out),
                _ => {}
            }
        }
    }
    let mut out = HashSet::new();
    walk(ty.to_token_stream(), &mut out);
    out
}

fn collect_all_field_types(data: &Data) -> Vec<&Type> {
    let mut tys = Vec::new();
    match data {
        Data::Struct(ds) => match &ds.fields {
            Fields::Named(n) => tys.extend(n.named.iter().map(|f| &f.ty)),
            Fields::Unnamed(u) => tys.extend(u.unnamed.iter().map(|f| &f.ty)),
            Fields::Unit => {}
        },
        Data::Enum(de) => {
            for v in &de.variants {
                match &v.fields {
                    Fields::Named(n) => tys.extend(n.named.iter().map(|f| &f.ty)),
                    Fields::Unnamed(u) => tys.extend(u.unnamed.iter().map(|f| &f.ty)),
                    Fields::Unit => {}
                }
            }
        }
        Data::Union(_) => {}
    }
    tys
}

/// Checks whether `ty` directly or transitively passes through a `Box<...>`
/// without first hitting a dynamic collection (`Vec`/`Option`/`Result`/`HashMap`
/// /`BTreeMap`) whose `MIN_WIRE_BYTES` does not depend on its element type.
///
/// Used to prevent `E0391` const-evaluation cycles across mutually recursive
/// boxed enums (`enum A { B(Box<B>) }` <-> `enum B { A(Box<A>) }`, `R2-BUG-08`).
fn contains_direct_box(ty: &Type) -> bool {
    match ty {
        Type::Path(tp) if tp.qself.is_none() => {
            let Some(last) = tp.path.segments.last() else {
                return false;
            };
            let name = last.ident.to_string();
            if name == "Box" {
                return true;
            }
            if matches!(
                name.as_str(),
                "Vec" | "Option" | "Result" | "HashMap" | "BTreeMap" | "PhantomData"
            ) {
                return false;
            }
            if let syn::PathArguments::AngleBracketed(ab) = &last.arguments {
                for arg in &ab.args {
                    if let syn::GenericArgument::Type(inner) = arg
                        && contains_direct_box(inner)
                    {
                        return true;
                    }
                }
            }
            false
        }
        Type::Tuple(tt) => tt.elems.iter().any(contains_direct_box),
        Type::Array(ta) => contains_direct_box(&ta.elem),
        Type::Group(tg) => contains_direct_box(&tg.elem),
        Type::Paren(tp) => contains_direct_box(&tp.elem),
        _ => false,
    }
}

/// Walks a field `syn::Type` containing a self-reference (`Self` or `self_name`)
/// and extracts only non-self sub-types that mention type parameters, so
/// recursive generics like `enum RouteTree<P: Protocol> { Hop(ActorRef<P>),
/// Branch(Vec<RouteTree<P>>) }` do NOT spuriously require `P: WireEncode/WireDecode`
/// (`R2-BUG-08`).
fn collect_non_self_bound_types(
    ty: &Type,
    self_name: &str,
    type_param_names: &HashSet<String>,
    out: &mut Vec<Type>,
) {
    let idents = type_token_idents(ty);
    if !idents.iter().any(|id| type_param_names.contains(id)) {
        return;
    }
    let has_self = idents.contains(self_name) || idents.contains("Self");
    if !has_self {
        out.push(ty.clone());
        return;
    }
    match ty {
        Type::Path(tp) if tp.qself.is_none() => {
            if let Some(last) = tp.path.segments.last() {
                let seg_name = last.ident.to_string();
                if seg_name == "Self" {
                    return;
                }
                if seg_name == self_name {
                    // For `SelfType<P, ...>`, bare declaration type parameters
                    // inherit `Self`'s own impl bounds; only recurse into non-bare
                    // nested type arguments (polymorphic recursion such as `SelfType<Vec<T>>`).
                    if let syn::PathArguments::AngleBracketed(ab) = &last.arguments {
                        for arg in &ab.args {
                            if let syn::GenericArgument::Type(inner) = arg {
                                let is_bare_param = matches!(
                                    inner,
                                    Type::Path(itp)
                                        if itp.qself.is_none()
                                            && itp.path.segments.len() == 1
                                            && itp.path.segments[0].arguments.is_empty()
                                            && type_param_names
                                                .contains(&itp.path.segments[0].ident.to_string())
                                );
                                if !is_bare_param {
                                    collect_non_self_bound_types(
                                        inner,
                                        self_name,
                                        type_param_names,
                                        out,
                                    );
                                }
                            }
                        }
                    }
                    return;
                }
                if let syn::PathArguments::AngleBracketed(ab) = &last.arguments {
                    for arg in &ab.args {
                        if let syn::GenericArgument::Type(inner) = arg {
                            collect_non_self_bound_types(inner, self_name, type_param_names, out);
                        }
                    }
                }
            }
        }
        Type::Tuple(tt) => {
            for elem in &tt.elems {
                collect_non_self_bound_types(elem, self_name, type_param_names, out);
            }
        }
        Type::Array(ta) => {
            collect_non_self_bound_types(&ta.elem, self_name, type_param_names, out);
        }
        Type::Group(tg) => {
            collect_non_self_bound_types(&tg.elem, self_name, type_param_names, out);
        }
        Type::Paren(tp) => {
            collect_non_self_bound_types(&tp.elem, self_name, type_param_names, out);
        }
        _ => {}
    }
}

/// Builds `Generics` with field-level `where FieldTy: WireEncode/WireDecode`
/// bounds (instead of blindly constraining every type parameter `T`), allowing
/// generic structs and recursive generic enums containing `ActorRef<P>` or
/// `PhantomData<T>` to compile cleanly while avoiding recursive trait-cycle bounds.
fn build_codec_generics(
    input: &DeriveInput,
    trait_bound: TokenStream,
    custom_bounds: &[WherePredicate],
) -> Generics {
    let mut g = input.generics.clone();
    if !custom_bounds.is_empty() {
        let wc = g.make_where_clause();
        for pred in custom_bounds {
            wc.predicates.push(pred.clone());
        }
        return g;
    }

    let type_params: Vec<&Ident> = input
        .generics
        .params
        .iter()
        .filter_map(|p| match p {
            GenericParam::Type(tp) => Some(&tp.ident),
            _ => None,
        })
        .collect();
    if type_params.is_empty() {
        return g;
    }

    let type_param_names: HashSet<String> = type_params.iter().map(|i| i.to_string()).collect();
    let self_name = input.ident.to_string();
    let mut seen_predicates: HashSet<String> = HashSet::new();
    let mut predicates: Vec<WherePredicate> = Vec::new();

    let mut bound_tys = Vec::new();
    for fty in collect_all_field_types(&input.data) {
        collect_non_self_bound_types(fty, &self_name, &type_param_names, &mut bound_tys);
    }
    for bty in bound_tys {
        let pred: WherePredicate = parse_quote!(#bty: #trait_bound);
        let key = pred.to_token_stream().to_string();
        if seen_predicates.insert(key) {
            predicates.push(pred);
        }
    }

    if !predicates.is_empty() {
        let wc = g.make_where_clause();
        for pred in predicates {
            wc.predicates.push(pred);
        }
    }
    g
}

fn fold_fixed_size_expr(raf: &Path, item_exprs: &[TokenStream]) -> TokenStream {
    match item_exprs.split_first() {
        None => quote! { ::core::option::Option::Some(0usize) },
        Some((first, [])) => first.clone(),
        Some((first, rest)) => quote! {
            {
                let mut __acc = #first;
                #(
                    __acc = #raf::internal::wire_buf::sum_fixed_size(__acc, #rest);
                )*
                __acc
            }
        },
    }
}

/// Expands `#[derive(WireCodec)]` for structs (named, tuple, unit) and enums.
pub(crate) fn expand_wire_codec(input: &DeriveInput) -> syn::Result<TokenStream> {
    let attrs = parse_wire_codec_attrs(input)?;
    let raf = attrs.crate_path;
    let ident = &input.ident;

    let enc_generics = build_codec_generics(input, quote!(#raf::WireEncode), &attrs.custom_bounds);
    let dec_generics = build_codec_generics(input, quote!(#raf::WireDecode), &attrs.custom_bounds);
    let (enc_impl_g, ty_g, enc_where) = enc_generics.split_for_impl();
    let (dec_impl_g, _, dec_where) = dec_generics.split_for_impl();

    struct WireCodecExpansion {
        enc_min_wire_bytes: TokenStream,
        enc_fixed_size: TokenStream,
        enc_fixed_depth: TokenStream,
        enc_exact_depth: TokenStream,
        enc_zst_work_units: TokenStream,
        may_detach_tail: TokenStream,
        may_have_bulk_align: TokenStream,
        detached_tail_len_body: Option<TokenStream>,
        bulk_align_hint_body: Option<TokenStream>,
        encode_tail_body: Option<TokenStream>,
        dec_fixed_size: TokenStream,
        dec_fixed_depth: TokenStream,
        dec_exact_depth: TokenStream,
        zst_work_units: TokenStream,
        size_hint_body: TokenStream,
        encode_body: TokenStream,
        encode_fixed_body: Option<TokenStream>,
        decode_body: TokenStream,
        decode_fixed_body: Option<TokenStream>,
        min_wire_bytes: TokenStream,
    }

    let self_name = ident.to_string();
    let exp = match &input.data {
        Data::Struct(ds) => match &ds.fields {
            Fields::Unit => WireCodecExpansion {
                enc_min_wire_bytes: quote! { 0usize },
                enc_fixed_size: quote! { ::core::option::Option::Some(0usize) },
                enc_fixed_depth: quote! { 0u8 },
                enc_exact_depth: quote! { ::core::option::Option::Some(0u8) },
                enc_zst_work_units: quote! { 1usize },
                may_detach_tail: quote! { false },
                may_have_bulk_align: quote! { false },
                detached_tail_len_body: None,
                bulk_align_hint_body: None,
                encode_tail_body: None,
                dec_fixed_size: quote! { ::core::option::Option::Some(0usize) },
                dec_fixed_depth: quote! { 0u8 },
                dec_exact_depth: quote! { ::core::option::Option::Some(0u8) },
                zst_work_units: quote! { 1usize },
                size_hint_body: quote! { 0usize },
                encode_body: quote! {
                    __raf_ctx.consume_zst_budget(1usize)
                },
                encode_fixed_body: Some(quote! {}),
                decode_body: quote! {
                    __raf_ctx.consume_zst_budget(1usize)?;
                    ::core::result::Result::Ok(Self)
                },
                decode_fixed_body: Some(quote! { ::core::result::Result::Ok(Self) }),
                min_wire_bytes: quote! { 0usize },
            },
            Fields::Named(named) => {
                let n_fields = named.named.len();
                let mut hint_exprs = Vec::with_capacity(n_fields);
                let mut enc_stmts = Vec::with_capacity(n_fields);
                let mut enc_tail_stmts = Vec::with_capacity(n_fields);
                let mut enc_fixed_stmts = Vec::with_capacity(n_fields);
                let mut dec_stmts = Vec::with_capacity(n_fields);
                let mut dec_fixed_stmts = Vec::with_capacity(n_fields);
                let mut enc_min_exprs = Vec::with_capacity(n_fields);
                let mut min_exprs = Vec::with_capacity(n_fields);
                let mut enc_fixed_acc = Vec::with_capacity(n_fields);
                let mut dec_fixed_acc = Vec::with_capacity(n_fields);
                let mut enc_depth_acc = Vec::with_capacity(n_fields);
                let mut depth_acc = Vec::with_capacity(n_fields);
                let mut enc_exact_acc = Vec::with_capacity(n_fields);
                let mut dec_exact_acc = Vec::with_capacity(n_fields);
                let mut enc_zst_acc = Vec::with_capacity(n_fields);
                let mut zst_acc = Vec::with_capacity(n_fields);
                let mut field_inits = Vec::with_capacity(n_fields);
                let mut align_const_steps = Vec::with_capacity(n_fields);
                let mut align_hint_steps = Vec::with_capacity(n_fields);
                let mut enc_prefix_calc = Vec::with_capacity(n_fields);
                let mut enc_prefix_writes = Vec::with_capacity(n_fields);
                let mut enc_rest_stmts = Vec::with_capacity(n_fields);
                let mut enc_tail_rest_stmts = Vec::with_capacity(n_fields);
                let mut dec_prefix_calc = Vec::with_capacity(n_fields);
                let mut dec_prefix_stmts = Vec::with_capacity(n_fields);
                let mut prefix_stopped_cyclic = false;
                let mut last_detach_info: Option<(&Ident, &Type)> = None;

                for (i, f) in named.named.iter().enumerate() {
                    let fname = f.ident.as_ref().expect("named field ident");
                    let bind = format_ident!("__raf_f_{i}");
                    let fty = &f.ty;
                    let is_last = i + 1 == n_fields;
                    field_inits.push(quote! { #fname: #bind });
                    hint_exprs.push(quote! { #raf::WireEncode::wire_size_hint(&self.#fname) });
                    enc_stmts.push(quote! {
                        #raf::WireEncode::wire_encode(&self.#fname, __raf_dst, __raf_ctx)?;
                    });
                    if is_last {
                        enc_tail_stmts.push(quote! {
                            #raf::WireEncode::wire_encode_tail(&self.#fname, __raf_dst, __raf_ctx)?;
                        });
                    } else {
                        enc_tail_stmts.push(quote! {
                            #raf::WireEncode::wire_encode(&self.#fname, __raf_dst, __raf_ctx)?;
                        });
                    }
                    enc_fixed_stmts.push(quote! {
                        <#fty as #raf::WireEncode>::wire_encode_fixed(&self.#fname, __raf_w);
                    });
                    dec_stmts.push(quote! {
                        let #bind = <#fty as #raf::WireDecode>::wire_decode(__raf_src, __raf_ctx)?;
                    });
                    dec_fixed_stmts.push(quote! {
                        let #bind = <#fty as #raf::WireDecode>::wire_decode_fixed(__raf_r)?;
                    });
                    let idents = type_token_idents(fty);
                    let maybe_cyclic_box = attrs.variable_only
                        || idents.contains(&self_name)
                        || idents.contains("Self")
                        || contains_direct_box(fty);
                    if maybe_cyclic_box {
                        // Break E0391 const-eval cycles on mutually recursive
                        // `struct Node { child: Box<Expr> } <-> enum Expr { Sub(Node) }` (`R3-BUG-08`).
                        prefix_stopped_cyclic = true;
                        enc_min_exprs.push(quote! { 0usize });
                        min_exprs.push(quote! { 0usize });
                        enc_fixed_acc.push(quote! { ::core::option::Option::None });
                        dec_fixed_acc.push(quote! { ::core::option::Option::None });
                        enc_exact_acc.push(quote! { __ed = ::core::option::Option::None; });
                        dec_exact_acc.push(quote! { __ed = ::core::option::Option::None; });
                        enc_rest_stmts.push(quote! {
                            #raf::WireEncode::wire_encode(&self.#fname, __raf_dst, __raf_ctx)?;
                        });
                        if is_last {
                            enc_tail_rest_stmts.push(quote! {
                                #raf::WireEncode::wire_encode_tail(&self.#fname, __raf_dst, __raf_ctx)?;
                            });
                        } else {
                            enc_tail_rest_stmts.push(quote! {
                                #raf::WireEncode::wire_encode(&self.#fname, __raf_dst, __raf_ctx)?;
                            });
                        }
                        dec_prefix_stmts.push(quote! {
                            let #bind = <#fty as #raf::WireDecode>::wire_decode(__raf_src, __raf_ctx)?;
                        });
                        if !is_last {
                            align_const_steps
                                .push(quote! { __prefix = ::core::option::Option::None; });
                            align_hint_steps
                                .push(quote! { __prefix = ::core::option::Option::None; });
                        }
                    } else {
                        if is_last {
                            last_detach_info = Some((fname, fty));
                        }
                        if !prefix_stopped_cyclic && n_fields >= 2 {
                            enc_prefix_calc.push(quote! {
                                if __p_open {
                                    if let ::core::option::Option::Some(__sz) =
                                        <#fty as #raf::WireEncode>::FIXED_WIRE_SIZE
                                        && __sz > 0usize
                                        && let ::core::option::Option::Some(__next) =
                                            __p_bytes.checked_add(__sz)
                                    {
                                        __p_count += 1usize;
                                        __p_bytes = __next;
                                        __p_depth = #raf::internal::wire_buf::max_depth(
                                            __p_depth,
                                            <#fty as #raf::WireEncode>::ENCODE_FIXED_WIRE_DEPTH,
                                        );
                                    } else {
                                        __p_open = false;
                                    }
                                }
                            });
                            enc_prefix_writes.push(quote! {
                                if #i < __p_count {
                                    <#fty as #raf::WireEncode>::wire_encode_fixed(&self.#fname, __raf_w);
                                }
                            });
                            enc_rest_stmts.push(quote! {
                                if !(__use_prefix && #i < __p_count) {
                                    #raf::WireEncode::wire_encode(&self.#fname, __raf_dst, __raf_ctx)?;
                                }
                            });
                            if is_last {
                                enc_tail_rest_stmts.push(quote! {
                                    if !(__use_prefix && #i < __p_count) {
                                        #raf::WireEncode::wire_encode_tail(&self.#fname, __raf_dst, __raf_ctx)?;
                                    }
                                });
                            } else {
                                enc_tail_rest_stmts.push(quote! {
                                    if !(__use_prefix && #i < __p_count) {
                                        #raf::WireEncode::wire_encode(&self.#fname, __raf_dst, __raf_ctx)?;
                                    }
                                });
                            }
                            dec_prefix_calc.push(quote! {
                                if __p_open {
                                    if let ::core::option::Option::Some(__sz) =
                                        <#fty as #raf::WireDecode>::FIXED_WIRE_SIZE
                                        && __sz > 0usize
                                        && let ::core::option::Option::Some(__next) =
                                            __p_bytes.checked_add(__sz)
                                    {
                                        __p_count += 1usize;
                                        __p_bytes = __next;
                                        __p_depth = #raf::internal::wire_buf::max_depth(
                                            __p_depth,
                                            <#fty as #raf::WireDecode>::FIXED_WIRE_DEPTH,
                                        );
                                    } else {
                                        __p_open = false;
                                    }
                                }
                            });
                            dec_prefix_stmts.push(quote! {
                                let #bind = if __use_prefix && #i < __p_count {
                                    <#fty as #raf::WireDecode>::wire_decode_fixed(
                                        __raf_prefix_r.as_mut().expect("fixed prefix reader"),
                                    )?
                                } else {
                                    <#fty as #raf::WireDecode>::wire_decode(__raf_src, __raf_ctx)?
                                };
                            });
                        } else {
                            enc_rest_stmts.push(quote! {
                                #raf::WireEncode::wire_encode(&self.#fname, __raf_dst, __raf_ctx)?;
                            });
                            if is_last {
                                enc_tail_rest_stmts.push(quote! {
                                    #raf::WireEncode::wire_encode_tail(&self.#fname, __raf_dst, __raf_ctx)?;
                                });
                            } else {
                                enc_tail_rest_stmts.push(quote! {
                                    #raf::WireEncode::wire_encode(&self.#fname, __raf_dst, __raf_ctx)?;
                                });
                            }
                            dec_prefix_stmts.push(quote! {
                                let #bind = <#fty as #raf::WireDecode>::wire_decode(__raf_src, __raf_ctx)?;
                            });
                        }
                        enc_min_exprs
                            .push(quote! { <#fty as #raf::WireEncode>::ENCODE_MIN_WIRE_BYTES });
                        min_exprs.push(quote! { <#fty as #raf::WireDecode>::MIN_WIRE_BYTES });
                        enc_fixed_acc.push(quote! { <#fty as #raf::WireEncode>::FIXED_WIRE_SIZE });
                        dec_fixed_acc.push(quote! { <#fty as #raf::WireDecode>::FIXED_WIRE_SIZE });
                        enc_depth_acc.push(quote! {
                            __d = #raf::internal::wire_buf::max_depth(
                                __d,
                                <#fty as #raf::WireEncode>::ENCODE_FIXED_WIRE_DEPTH,
                            );
                        });
                        depth_acc.push(quote! {
                            __d = #raf::internal::wire_buf::max_depth(
                                __d,
                                <#fty as #raf::WireDecode>::FIXED_WIRE_DEPTH,
                            );
                        });
                        enc_exact_acc.push(quote! {
                            __ed = #raf::internal::wire_buf::max_exact_depth(
                                __ed,
                                <#fty as #raf::WireEncode>::EXACT_ENCODE_DEPTH,
                            );
                        });
                        dec_exact_acc.push(quote! {
                            __ed = #raf::internal::wire_buf::max_exact_depth(
                                __ed,
                                <#fty as #raf::WireDecode>::EXACT_DECODE_DEPTH,
                            );
                        });
                        enc_zst_acc.push(quote! {
                            let __fu = <#fty as #raf::WireEncode>::ENCODE_ZST_WORK_UNITS;
                            __u = __u.saturating_add(if __fu == 0 { 1usize } else { __fu });
                        });
                        zst_acc.push(quote! {
                            let __fu = <#fty as #raf::WireDecode>::ZST_WORK_UNITS;
                            __u = __u.saturating_add(if __fu == 0 { 1usize } else { __fu });
                        });
                        align_const_steps.push(quote! {
                            if __prefix.is_some()
                                && <#fty as #raf::WireEncode>::MAY_HAVE_BULK_ALIGN
                            {
                                __has = true;
                            }
                        });
                        align_hint_steps.push(quote! {
                            if let ::core::option::Option::Some(__off) = __prefix
                                && <#fty as #raf::WireEncode>::MAY_HAVE_BULK_ALIGN
                                && let ::core::option::Option::Some((__rel, __m)) =
                                    #raf::WireEncode::wire_bulk_align_hint(&self.#fname)
                            {
                                return ::core::option::Option::Some((
                                    __off.saturating_add(__rel),
                                    __m,
                                ));
                            }
                        });
                        if !is_last {
                            align_const_steps.push(quote! {
                                __prefix = #raf::internal::wire_buf::sum_fixed_size(
                                    __prefix,
                                    <#fty as #raf::WireEncode>::FIXED_WIRE_SIZE,
                                );
                            });
                            align_hint_steps.push(quote! {
                                __prefix = #raf::internal::wire_buf::sum_fixed_size(
                                    __prefix,
                                    <#fty as #raf::WireEncode>::FIXED_WIRE_SIZE,
                                );
                            });
                        }
                    }
                }

                let enc_body_inner = if !enc_prefix_writes.is_empty() {
                    quote! {
                        __raf_ctx.reserve_unplanned(__raf_dst, || #raf::WireEncode::wire_size_hint(self));
                        let (__p_count, __p_bytes, __p_depth): (usize, usize, u8) = {
                            let mut __p_open = true;
                            let mut __p_count = 0usize;
                            let mut __p_bytes = 0usize;
                            let mut __p_depth = 0u8;
                            #(#enc_prefix_calc)*
                            let _ = __p_open;
                            (__p_count, __p_bytes, __p_depth)
                        };
                        let __use_prefix = __p_count >= 2usize && __p_bytes > 0usize;
                        if __use_prefix {
                            if __p_depth > 0u8
                                && <Self as #raf::WireEncode>::EXACT_ENCODE_DEPTH.is_none()
                            {
                                __raf_ctx.check_fixed_depth(__p_depth)?;
                            }
                            __raf_ctx.check_additional_budget(__raf_dst, __p_bytes)?;
                            #raf::internal::wire_buf::write_fixed_with(
                                __raf_dst,
                                __p_bytes,
                                |__raf_w| {
                                    #(#enc_prefix_writes)*
                                },
                            );
                        }
                        #(#enc_rest_stmts)*
                        __raf_ctx.check_frame_budget(__raf_dst)
                    }
                } else {
                    quote! {
                        __raf_ctx.reserve_unplanned(__raf_dst, || #raf::WireEncode::wire_size_hint(self));
                        #(#enc_stmts)*
                        __raf_ctx.check_frame_budget(__raf_dst)
                    }
                };
                let enc_tail_inner = if !enc_prefix_writes.is_empty() {
                    quote! {
                        __raf_ctx.reserve_unplanned(__raf_dst, || #raf::WireEncode::wire_size_hint(self));
                        let (__p_count, __p_bytes, __p_depth): (usize, usize, u8) = {
                            let mut __p_open = true;
                            let mut __p_count = 0usize;
                            let mut __p_bytes = 0usize;
                            let mut __p_depth = 0u8;
                            #(#enc_prefix_calc)*
                            let _ = __p_open;
                            (__p_count, __p_bytes, __p_depth)
                        };
                        let __use_prefix = __p_count >= 2usize && __p_bytes > 0usize;
                        if __use_prefix {
                            if __p_depth > 0u8
                                && <Self as #raf::WireEncode>::EXACT_ENCODE_DEPTH.is_none()
                            {
                                __raf_ctx.check_fixed_depth(__p_depth)?;
                            }
                            __raf_ctx.check_additional_budget(__raf_dst, __p_bytes)?;
                            #raf::internal::wire_buf::write_fixed_with(
                                __raf_dst,
                                __p_bytes,
                                |__raf_w| {
                                    #(#enc_prefix_writes)*
                                },
                            );
                        }
                        #(#enc_tail_rest_stmts)*
                        __raf_ctx.check_frame_budget(__raf_dst)
                    }
                } else {
                    quote! {
                        __raf_ctx.reserve_unplanned(__raf_dst, || #raf::WireEncode::wire_size_hint(self));
                        #(#enc_tail_stmts)*
                        __raf_ctx.check_frame_budget(__raf_dst)
                    }
                };
                let dec_body_inner = if !dec_prefix_calc.is_empty() {
                    quote! {
                        let (__p_count, __p_bytes, __p_depth): (usize, usize, u8) = {
                            let mut __p_open = true;
                            let mut __p_count = 0usize;
                            let mut __p_bytes = 0usize;
                            let mut __p_depth = 0u8;
                            #(#dec_prefix_calc)*
                            let _ = __p_open;
                            (__p_count, __p_bytes, __p_depth)
                        };
                        let __use_prefix = __p_count >= 2usize && __p_bytes > 0usize;
                        let mut __raf_prefix_r = if __use_prefix {
                            if __p_depth > 0u8
                                && <Self as #raf::WireDecode>::EXACT_DECODE_DEPTH.is_none()
                            {
                                __raf_ctx.check_fixed_depth(__p_depth)?;
                            }
                            ::core::option::Option::Some(
                                #raf::internal::wire_buf::FixedBufReader::take(
                                    __raf_src,
                                    __p_bytes,
                                )?,
                            )
                        } else {
                            ::core::option::Option::None
                        };
                        #(#dec_prefix_stmts)*
                        ::core::result::Result::Ok(Self { #(#field_inits,)* })
                    }
                } else {
                    quote! {
                        #(#dec_stmts)*
                        ::core::result::Result::Ok(Self { #(#field_inits,)* })
                    }
                };

                let (may_detach_tail, detached_tail_len_body, encode_tail_body) =
                    if let Some((last_fname, last_ty)) = last_detach_info {
                        (
                            quote! { <#last_ty as #raf::WireEncode>::MAY_DETACH_TAIL },
                            Some(quote! {
                                if <Self as #raf::WireEncode>::MAY_DETACH_TAIL {
                                    #raf::WireEncode::wire_detached_tail_len(&self.#last_fname)
                                } else {
                                    0usize
                                }
                            }),
                            Some(quote! {
                                if !<Self as #raf::WireEncode>::MAY_DETACH_TAIL {
                                    return <Self as #raf::WireEncode>::wire_encode(
                                        self,
                                        __raf_dst,
                                        __raf_ctx,
                                    );
                                }
                                if let ::core::option::Option::Some(__exact_d) =
                                    <Self as #raf::WireEncode>::EXACT_ENCODE_DEPTH
                                {
                                    __raf_ctx.check_fixed_depth(__exact_d)?;
                                    return { #enc_tail_inner };
                                }
                                __raf_ctx.enter_nested(|__raf_ctx| {
                                    #enc_tail_inner
                                })
                            }),
                        )
                    } else {
                        (quote! { false }, None, None)
                    };

                let (may_have_bulk_align, bulk_align_hint_body) = if n_fields == 0 {
                    (quote! { false }, None)
                } else {
                    (
                        quote! {
                            {
                                #[allow(unused_mut)]
                                let mut __prefix: ::core::option::Option<usize> =
                                    ::core::option::Option::Some(0usize);
                                let mut __has = false;
                                #(#align_const_steps)*
                                let _ = __prefix;
                                __has
                            }
                        },
                        Some(quote! {
                            if !<Self as #raf::WireEncode>::MAY_HAVE_BULK_ALIGN {
                                return ::core::option::Option::None;
                            }
                            #[allow(unused_mut)]
                            let mut __prefix: ::core::option::Option<usize> =
                                ::core::option::Option::Some(0usize);
                            #(#align_hint_steps)*
                            let _ = __prefix;
                            ::core::option::Option::None
                        }),
                    )
                };

                WireCodecExpansion {
                    enc_min_wire_bytes: quote! { 0usize #(.saturating_add(#enc_min_exprs))* },
                    enc_fixed_size: fold_fixed_size_expr(&raf, &enc_fixed_acc),
                    enc_fixed_depth: if enc_depth_acc.is_empty() {
                        quote! { 1u8 }
                    } else {
                        quote! {
                            {
                                let mut __d = 0u8;
                                #(#enc_depth_acc)*
                                #raf::internal::wire_buf::inc_depth(__d)
                            }
                        }
                    },
                    enc_exact_depth: if enc_exact_acc.is_empty() {
                        quote! { ::core::option::Option::Some(1u8) }
                    } else {
                        quote! {
                            {
                                let mut __ed = ::core::option::Option::Some(0u8);
                                #(#enc_exact_acc)*
                                #raf::internal::wire_buf::inc_exact_depth(__ed)
                            }
                        }
                    },
                    enc_zst_work_units: quote! {
                        if ::core::matches!(
                            <Self as #raf::WireEncode>::FIXED_WIRE_SIZE,
                            ::core::option::Option::Some(0usize)
                        ) {
                            let mut __u = 0usize;
                            #(#enc_zst_acc)*
                            if __u == 0usize { 1usize } else { __u }
                        } else {
                            0usize
                        }
                    },
                    may_detach_tail,
                    may_have_bulk_align,
                    detached_tail_len_body,
                    bulk_align_hint_body,
                    encode_tail_body,
                    dec_fixed_size: fold_fixed_size_expr(&raf, &dec_fixed_acc),
                    dec_fixed_depth: if depth_acc.is_empty() {
                        quote! { 1u8 }
                    } else {
                        quote! {
                            {
                                let mut __d = 0u8;
                                #(#depth_acc)*
                                #raf::internal::wire_buf::inc_depth(__d)
                            }
                        }
                    },
                    dec_exact_depth: if dec_exact_acc.is_empty() {
                        quote! { ::core::option::Option::Some(1u8) }
                    } else {
                        quote! {
                            {
                                let mut __ed = ::core::option::Option::Some(0u8);
                                #(#dec_exact_acc)*
                                #raf::internal::wire_buf::inc_exact_depth(__ed)
                            }
                        }
                    },
                    zst_work_units: quote! {
                        if ::core::matches!(
                            <Self as #raf::WireDecode>::FIXED_WIRE_SIZE,
                            ::core::option::Option::Some(0usize)
                        ) {
                            let mut __u = 0usize;
                            #(#zst_acc)*
                            if __u == 0usize { 1usize } else { __u }
                        } else {
                            0usize
                        }
                    },
                    size_hint_body: quote! {
                        if let ::core::option::Option::Some(__fixed) =
                            <Self as #raf::WireEncode>::FIXED_WIRE_SIZE
                        {
                            return __fixed;
                        }
                        0usize #(.saturating_add(#hint_exprs))*
                    },
                    encode_body: quote! {
                        if let ::core::option::Option::Some(__fixed) =
                            <Self as #raf::WireEncode>::FIXED_WIRE_SIZE
                        {
                            if __fixed == 0usize {
                                let __units = <Self as #raf::WireEncode>::ENCODE_ZST_WORK_UNITS;
                                __raf_ctx.consume_zst_budget(
                                    if __units == 0usize { 1usize } else { __units },
                                )?;
                            }
                            __raf_ctx.check_fixed_depth(
                                <Self as #raf::WireEncode>::ENCODE_FIXED_WIRE_DEPTH,
                            )?;
                            __raf_ctx.check_additional_budget(__raf_dst, __fixed)?;
                            #raf::internal::wire_buf::write_fixed_with(
                                __raf_dst,
                                __fixed,
                                |__raf_w| {
                                    <Self as #raf::WireEncode>::wire_encode_fixed(self, __raf_w);
                                },
                            );
                            return ::core::result::Result::Ok(());
                        }
                        if let ::core::option::Option::Some(__exact_d) =
                            <Self as #raf::WireEncode>::EXACT_ENCODE_DEPTH
                        {
                            __raf_ctx.check_fixed_depth(__exact_d)?;
                            return { #enc_body_inner };
                        }
                        __raf_ctx.enter_nested(|__raf_ctx| {
                            #enc_body_inner
                        })
                    },
                    encode_fixed_body: Some(quote! {
                        let _ = __raf_w;
                        #(#enc_fixed_stmts)*
                    }),
                    decode_body: quote! {
                        if let ::core::option::Option::Some(__fixed) =
                            <Self as #raf::WireDecode>::FIXED_WIRE_SIZE
                        {
                            if __fixed == 0usize {
                                let __units = <Self as #raf::WireDecode>::ZST_WORK_UNITS;
                                __raf_ctx.consume_zst_budget(
                                    if __units == 0usize { 1usize } else { __units },
                                )?;
                            }
                            __raf_ctx.check_fixed_depth(
                                <Self as #raf::WireDecode>::FIXED_WIRE_DEPTH,
                            )?;
                            let mut __raf_r =
                                #raf::internal::wire_buf::FixedBufReader::take(__raf_src, __fixed)?;
                            return <Self as #raf::WireDecode>::wire_decode_fixed(&mut __raf_r);
                        }
                        if let ::core::option::Option::Some(__exact_d) =
                            <Self as #raf::WireDecode>::EXACT_DECODE_DEPTH
                        {
                            __raf_ctx.check_fixed_depth(__exact_d)?;
                            return { #dec_body_inner };
                        }
                        __raf_ctx.enter_nested(|__raf_ctx| {
                            #dec_body_inner
                        })
                    },
                    decode_fixed_body: Some(quote! {
                        let _ = __raf_r;
                        #(#dec_fixed_stmts)*
                        ::core::result::Result::Ok(Self { #(#field_inits,)* })
                    }),
                    min_wire_bytes: quote! { 0usize #(.saturating_add(#min_exprs))* },
                }
            }
            Fields::Unnamed(unnamed) => {
                let n_fields = unnamed.unnamed.len();
                let mut hint_exprs = Vec::with_capacity(n_fields);
                let mut enc_stmts = Vec::with_capacity(n_fields);
                let mut enc_tail_stmts = Vec::with_capacity(n_fields);
                let mut enc_fixed_stmts = Vec::with_capacity(n_fields);
                let mut dec_stmts = Vec::with_capacity(n_fields);
                let mut dec_fixed_stmts = Vec::with_capacity(n_fields);
                let mut enc_min_exprs = Vec::with_capacity(n_fields);
                let mut min_exprs = Vec::with_capacity(n_fields);
                let mut enc_fixed_acc = Vec::with_capacity(n_fields);
                let mut dec_fixed_acc = Vec::with_capacity(n_fields);
                let mut enc_depth_acc = Vec::with_capacity(n_fields);
                let mut depth_acc = Vec::with_capacity(n_fields);
                let mut enc_exact_acc = Vec::with_capacity(n_fields);
                let mut dec_exact_acc = Vec::with_capacity(n_fields);
                let mut enc_zst_acc = Vec::with_capacity(n_fields);
                let mut zst_acc = Vec::with_capacity(n_fields);
                let mut bindings = Vec::with_capacity(n_fields);
                let mut align_const_steps = Vec::with_capacity(n_fields);
                let mut align_hint_steps = Vec::with_capacity(n_fields);
                let mut enc_prefix_calc = Vec::with_capacity(n_fields);
                let mut enc_prefix_writes = Vec::with_capacity(n_fields);
                let mut enc_rest_stmts = Vec::with_capacity(n_fields);
                let mut enc_tail_rest_stmts = Vec::with_capacity(n_fields);
                let mut dec_prefix_calc = Vec::with_capacity(n_fields);
                let mut dec_prefix_stmts = Vec::with_capacity(n_fields);
                let mut prefix_stopped_cyclic = false;
                let mut last_detach_info: Option<(Index, &Type)> = None;

                for (i, f) in unnamed.unnamed.iter().enumerate() {
                    let idx = Index::from(i);
                    let bind = format_ident!("__raf_f_{i}");
                    let fty = &f.ty;
                    let is_last = i + 1 == n_fields;
                    bindings.push(bind.clone());
                    hint_exprs.push(quote! { #raf::WireEncode::wire_size_hint(&self.#idx) });
                    enc_stmts.push(quote! {
                        #raf::WireEncode::wire_encode(&self.#idx, __raf_dst, __raf_ctx)?;
                    });
                    if is_last {
                        enc_tail_stmts.push(quote! {
                            #raf::WireEncode::wire_encode_tail(&self.#idx, __raf_dst, __raf_ctx)?;
                        });
                    } else {
                        enc_tail_stmts.push(quote! {
                            #raf::WireEncode::wire_encode(&self.#idx, __raf_dst, __raf_ctx)?;
                        });
                    }
                    enc_fixed_stmts.push(quote! {
                        <#fty as #raf::WireEncode>::wire_encode_fixed(&self.#idx, __raf_w);
                    });
                    dec_stmts.push(quote! {
                        let #bind = <#fty as #raf::WireDecode>::wire_decode(__raf_src, __raf_ctx)?;
                    });
                    dec_fixed_stmts.push(quote! {
                        let #bind = <#fty as #raf::WireDecode>::wire_decode_fixed(__raf_r)?;
                    });
                    let idents = type_token_idents(fty);
                    let maybe_cyclic_box = attrs.variable_only
                        || idents.contains(&self_name)
                        || idents.contains("Self")
                        || contains_direct_box(fty);
                    if maybe_cyclic_box {
                        prefix_stopped_cyclic = true;
                        enc_min_exprs.push(quote! { 0usize });
                        min_exprs.push(quote! { 0usize });
                        enc_fixed_acc.push(quote! { ::core::option::Option::None });
                        dec_fixed_acc.push(quote! { ::core::option::Option::None });
                        enc_exact_acc.push(quote! { __ed = ::core::option::Option::None; });
                        dec_exact_acc.push(quote! { __ed = ::core::option::Option::None; });
                        enc_rest_stmts.push(quote! {
                            #raf::WireEncode::wire_encode(&self.#idx, __raf_dst, __raf_ctx)?;
                        });
                        if is_last {
                            enc_tail_rest_stmts.push(quote! {
                                #raf::WireEncode::wire_encode_tail(&self.#idx, __raf_dst, __raf_ctx)?;
                            });
                        } else {
                            enc_tail_rest_stmts.push(quote! {
                                #raf::WireEncode::wire_encode(&self.#idx, __raf_dst, __raf_ctx)?;
                            });
                        }
                        dec_prefix_stmts.push(quote! {
                            let #bind = <#fty as #raf::WireDecode>::wire_decode(__raf_src, __raf_ctx)?;
                        });
                        if !is_last {
                            align_const_steps
                                .push(quote! { __prefix = ::core::option::Option::None; });
                            align_hint_steps
                                .push(quote! { __prefix = ::core::option::Option::None; });
                        }
                    } else {
                        if is_last {
                            last_detach_info = Some((idx.clone(), fty));
                        }
                        if !prefix_stopped_cyclic && n_fields >= 2 {
                            enc_prefix_calc.push(quote! {
                                if __p_open {
                                    if let ::core::option::Option::Some(__sz) =
                                        <#fty as #raf::WireEncode>::FIXED_WIRE_SIZE
                                        && __sz > 0usize
                                        && let ::core::option::Option::Some(__next) =
                                            __p_bytes.checked_add(__sz)
                                    {
                                        __p_count += 1usize;
                                        __p_bytes = __next;
                                        __p_depth = #raf::internal::wire_buf::max_depth(
                                            __p_depth,
                                            <#fty as #raf::WireEncode>::ENCODE_FIXED_WIRE_DEPTH,
                                        );
                                    } else {
                                        __p_open = false;
                                    }
                                }
                            });
                            enc_prefix_writes.push(quote! {
                                if #i < __p_count {
                                    <#fty as #raf::WireEncode>::wire_encode_fixed(&self.#idx, __raf_w);
                                }
                            });
                            enc_rest_stmts.push(quote! {
                                if !(__use_prefix && #i < __p_count) {
                                    #raf::WireEncode::wire_encode(&self.#idx, __raf_dst, __raf_ctx)?;
                                }
                            });
                            if is_last {
                                enc_tail_rest_stmts.push(quote! {
                                    if !(__use_prefix && #i < __p_count) {
                                        #raf::WireEncode::wire_encode_tail(&self.#idx, __raf_dst, __raf_ctx)?;
                                    }
                                });
                            } else {
                                enc_tail_rest_stmts.push(quote! {
                                    if !(__use_prefix && #i < __p_count) {
                                        #raf::WireEncode::wire_encode(&self.#idx, __raf_dst, __raf_ctx)?;
                                    }
                                });
                            }
                            dec_prefix_calc.push(quote! {
                                if __p_open {
                                    if let ::core::option::Option::Some(__sz) =
                                        <#fty as #raf::WireDecode>::FIXED_WIRE_SIZE
                                        && __sz > 0usize
                                        && let ::core::option::Option::Some(__next) =
                                            __p_bytes.checked_add(__sz)
                                    {
                                        __p_count += 1usize;
                                        __p_bytes = __next;
                                        __p_depth = #raf::internal::wire_buf::max_depth(
                                            __p_depth,
                                            <#fty as #raf::WireDecode>::FIXED_WIRE_DEPTH,
                                        );
                                    } else {
                                        __p_open = false;
                                    }
                                }
                            });
                            dec_prefix_stmts.push(quote! {
                                let #bind = if __use_prefix && #i < __p_count {
                                    <#fty as #raf::WireDecode>::wire_decode_fixed(
                                        __raf_prefix_r.as_mut().expect("fixed prefix reader"),
                                    )?
                                } else {
                                    <#fty as #raf::WireDecode>::wire_decode(__raf_src, __raf_ctx)?
                                };
                            });
                        } else {
                            enc_rest_stmts.push(quote! {
                                #raf::WireEncode::wire_encode(&self.#idx, __raf_dst, __raf_ctx)?;
                            });
                            if is_last {
                                enc_tail_rest_stmts.push(quote! {
                                    #raf::WireEncode::wire_encode_tail(&self.#idx, __raf_dst, __raf_ctx)?;
                                });
                            } else {
                                enc_tail_rest_stmts.push(quote! {
                                    #raf::WireEncode::wire_encode(&self.#idx, __raf_dst, __raf_ctx)?;
                                });
                            }
                            dec_prefix_stmts.push(quote! {
                                let #bind = <#fty as #raf::WireDecode>::wire_decode(__raf_src, __raf_ctx)?;
                            });
                        }
                        enc_min_exprs
                            .push(quote! { <#fty as #raf::WireEncode>::ENCODE_MIN_WIRE_BYTES });
                        min_exprs.push(quote! { <#fty as #raf::WireDecode>::MIN_WIRE_BYTES });
                        enc_fixed_acc.push(quote! { <#fty as #raf::WireEncode>::FIXED_WIRE_SIZE });
                        dec_fixed_acc.push(quote! { <#fty as #raf::WireDecode>::FIXED_WIRE_SIZE });
                        enc_depth_acc.push(quote! {
                            __d = #raf::internal::wire_buf::max_depth(
                                __d,
                                <#fty as #raf::WireEncode>::ENCODE_FIXED_WIRE_DEPTH,
                            );
                        });
                        depth_acc.push(quote! {
                            __d = #raf::internal::wire_buf::max_depth(
                                __d,
                                <#fty as #raf::WireDecode>::FIXED_WIRE_DEPTH,
                            );
                        });
                        enc_exact_acc.push(quote! {
                            __ed = #raf::internal::wire_buf::max_exact_depth(
                                __ed,
                                <#fty as #raf::WireEncode>::EXACT_ENCODE_DEPTH,
                            );
                        });
                        dec_exact_acc.push(quote! {
                            __ed = #raf::internal::wire_buf::max_exact_depth(
                                __ed,
                                <#fty as #raf::WireDecode>::EXACT_DECODE_DEPTH,
                            );
                        });
                        enc_zst_acc.push(quote! {
                            let __fu = <#fty as #raf::WireEncode>::ENCODE_ZST_WORK_UNITS;
                            __u = __u.saturating_add(if __fu == 0 { 1usize } else { __fu });
                        });
                        zst_acc.push(quote! {
                            let __fu = <#fty as #raf::WireDecode>::ZST_WORK_UNITS;
                            __u = __u.saturating_add(if __fu == 0 { 1usize } else { __fu });
                        });
                        align_const_steps.push(quote! {
                            if __prefix.is_some()
                                && <#fty as #raf::WireEncode>::MAY_HAVE_BULK_ALIGN
                            {
                                __has = true;
                            }
                        });
                        align_hint_steps.push(quote! {
                            if let ::core::option::Option::Some(__off) = __prefix
                                && <#fty as #raf::WireEncode>::MAY_HAVE_BULK_ALIGN
                                && let ::core::option::Option::Some((__rel, __m)) =
                                    #raf::WireEncode::wire_bulk_align_hint(&self.#idx)
                            {
                                return ::core::option::Option::Some((
                                    __off.saturating_add(__rel),
                                    __m,
                                ));
                            }
                        });
                        if !is_last {
                            align_const_steps.push(quote! {
                                __prefix = #raf::internal::wire_buf::sum_fixed_size(
                                    __prefix,
                                    <#fty as #raf::WireEncode>::FIXED_WIRE_SIZE,
                                );
                            });
                            align_hint_steps.push(quote! {
                                __prefix = #raf::internal::wire_buf::sum_fixed_size(
                                    __prefix,
                                    <#fty as #raf::WireEncode>::FIXED_WIRE_SIZE,
                                );
                            });
                        }
                    }
                }

                let enc_body_inner = if !enc_prefix_writes.is_empty() {
                    quote! {
                        __raf_ctx.reserve_unplanned(__raf_dst, || #raf::WireEncode::wire_size_hint(self));
                        let (__p_count, __p_bytes, __p_depth): (usize, usize, u8) = {
                            let mut __p_open = true;
                            let mut __p_count = 0usize;
                            let mut __p_bytes = 0usize;
                            let mut __p_depth = 0u8;
                            #(#enc_prefix_calc)*
                            let _ = __p_open;
                            (__p_count, __p_bytes, __p_depth)
                        };
                        let __use_prefix = __p_count >= 2usize && __p_bytes > 0usize;
                        if __use_prefix {
                            if __p_depth > 0u8
                                && <Self as #raf::WireEncode>::EXACT_ENCODE_DEPTH.is_none()
                            {
                                __raf_ctx.check_fixed_depth(__p_depth)?;
                            }
                            __raf_ctx.check_additional_budget(__raf_dst, __p_bytes)?;
                            #raf::internal::wire_buf::write_fixed_with(
                                __raf_dst,
                                __p_bytes,
                                |__raf_w| {
                                    #(#enc_prefix_writes)*
                                },
                            );
                        }
                        #(#enc_rest_stmts)*
                        __raf_ctx.check_frame_budget(__raf_dst)
                    }
                } else {
                    quote! {
                        __raf_ctx.reserve_unplanned(__raf_dst, || #raf::WireEncode::wire_size_hint(self));
                        #(#enc_stmts)*
                        __raf_ctx.check_frame_budget(__raf_dst)
                    }
                };
                let enc_tail_inner = if !enc_prefix_writes.is_empty() {
                    quote! {
                        __raf_ctx.reserve_unplanned(__raf_dst, || #raf::WireEncode::wire_size_hint(self));
                        let (__p_count, __p_bytes, __p_depth): (usize, usize, u8) = {
                            let mut __p_open = true;
                            let mut __p_count = 0usize;
                            let mut __p_bytes = 0usize;
                            let mut __p_depth = 0u8;
                            #(#enc_prefix_calc)*
                            let _ = __p_open;
                            (__p_count, __p_bytes, __p_depth)
                        };
                        let __use_prefix = __p_count >= 2usize && __p_bytes > 0usize;
                        if __use_prefix {
                            if __p_depth > 0u8
                                && <Self as #raf::WireEncode>::EXACT_ENCODE_DEPTH.is_none()
                            {
                                __raf_ctx.check_fixed_depth(__p_depth)?;
                            }
                            __raf_ctx.check_additional_budget(__raf_dst, __p_bytes)?;
                            #raf::internal::wire_buf::write_fixed_with(
                                __raf_dst,
                                __p_bytes,
                                |__raf_w| {
                                    #(#enc_prefix_writes)*
                                },
                            );
                        }
                        #(#enc_tail_rest_stmts)*
                        __raf_ctx.check_frame_budget(__raf_dst)
                    }
                } else {
                    quote! {
                        __raf_ctx.reserve_unplanned(__raf_dst, || #raf::WireEncode::wire_size_hint(self));
                        #(#enc_tail_stmts)*
                        __raf_ctx.check_frame_budget(__raf_dst)
                    }
                };
                let dec_body_inner = if !dec_prefix_calc.is_empty() {
                    quote! {
                        let (__p_count, __p_bytes, __p_depth): (usize, usize, u8) = {
                            let mut __p_open = true;
                            let mut __p_count = 0usize;
                            let mut __p_bytes = 0usize;
                            let mut __p_depth = 0u8;
                            #(#dec_prefix_calc)*
                            let _ = __p_open;
                            (__p_count, __p_bytes, __p_depth)
                        };
                        let __use_prefix = __p_count >= 2usize && __p_bytes > 0usize;
                        let mut __raf_prefix_r = if __use_prefix {
                            if __p_depth > 0u8
                                && <Self as #raf::WireDecode>::EXACT_DECODE_DEPTH.is_none()
                            {
                                __raf_ctx.check_fixed_depth(__p_depth)?;
                            }
                            ::core::option::Option::Some(
                                #raf::internal::wire_buf::FixedBufReader::take(
                                    __raf_src,
                                    __p_bytes,
                                )?,
                            )
                        } else {
                            ::core::option::Option::None
                        };
                        #(#dec_prefix_stmts)*
                        ::core::result::Result::Ok(Self(#(#bindings,)*))
                    }
                } else {
                    quote! {
                        #(#dec_stmts)*
                        ::core::result::Result::Ok(Self(#(#bindings,)*))
                    }
                };

                let (may_detach_tail, detached_tail_len_body, encode_tail_body) =
                    if let Some((last_idx, last_ty)) = last_detach_info {
                        (
                            quote! { <#last_ty as #raf::WireEncode>::MAY_DETACH_TAIL },
                            Some(quote! {
                                if <Self as #raf::WireEncode>::MAY_DETACH_TAIL {
                                    #raf::WireEncode::wire_detached_tail_len(&self.#last_idx)
                                } else {
                                    0usize
                                }
                            }),
                            Some(quote! {
                                if !<Self as #raf::WireEncode>::MAY_DETACH_TAIL {
                                    return <Self as #raf::WireEncode>::wire_encode(
                                        self,
                                        __raf_dst,
                                        __raf_ctx,
                                    );
                                }
                                if let ::core::option::Option::Some(__exact_d) =
                                    <Self as #raf::WireEncode>::EXACT_ENCODE_DEPTH
                                {
                                    __raf_ctx.check_fixed_depth(__exact_d)?;
                                    return { #enc_tail_inner };
                                }
                                __raf_ctx.enter_nested(|__raf_ctx| {
                                    #enc_tail_inner
                                })
                            }),
                        )
                    } else {
                        (quote! { false }, None, None)
                    };

                let (may_have_bulk_align, bulk_align_hint_body) = if n_fields == 0 {
                    (quote! { false }, None)
                } else {
                    (
                        quote! {
                            {
                                #[allow(unused_mut)]
                                let mut __prefix: ::core::option::Option<usize> =
                                    ::core::option::Option::Some(0usize);
                                let mut __has = false;
                                #(#align_const_steps)*
                                let _ = __prefix;
                                __has
                            }
                        },
                        Some(quote! {
                            if !<Self as #raf::WireEncode>::MAY_HAVE_BULK_ALIGN {
                                return ::core::option::Option::None;
                            }
                            #[allow(unused_mut)]
                            let mut __prefix: ::core::option::Option<usize> =
                                ::core::option::Option::Some(0usize);
                            #(#align_hint_steps)*
                            let _ = __prefix;
                            ::core::option::Option::None
                        }),
                    )
                };

                WireCodecExpansion {
                    enc_min_wire_bytes: quote! { 0usize #(.saturating_add(#enc_min_exprs))* },
                    enc_fixed_size: fold_fixed_size_expr(&raf, &enc_fixed_acc),
                    enc_fixed_depth: if enc_depth_acc.is_empty() {
                        quote! { 1u8 }
                    } else {
                        quote! {
                            {
                                let mut __d = 0u8;
                                #(#enc_depth_acc)*
                                #raf::internal::wire_buf::inc_depth(__d)
                            }
                        }
                    },
                    enc_exact_depth: if enc_exact_acc.is_empty() {
                        quote! { ::core::option::Option::Some(1u8) }
                    } else {
                        quote! {
                            {
                                let mut __ed = ::core::option::Option::Some(0u8);
                                #(#enc_exact_acc)*
                                #raf::internal::wire_buf::inc_exact_depth(__ed)
                            }
                        }
                    },
                    enc_zst_work_units: quote! {
                        if ::core::matches!(
                            <Self as #raf::WireEncode>::FIXED_WIRE_SIZE,
                            ::core::option::Option::Some(0usize)
                        ) {
                            let mut __u = 0usize;
                            #(#enc_zst_acc)*
                            if __u == 0usize { 1usize } else { __u }
                        } else {
                            0usize
                        }
                    },
                    may_detach_tail,
                    may_have_bulk_align,
                    detached_tail_len_body,
                    bulk_align_hint_body,
                    encode_tail_body,
                    dec_fixed_size: fold_fixed_size_expr(&raf, &dec_fixed_acc),
                    dec_fixed_depth: if depth_acc.is_empty() {
                        quote! { 1u8 }
                    } else {
                        quote! {
                            {
                                let mut __d = 0u8;
                                #(#depth_acc)*
                                #raf::internal::wire_buf::inc_depth(__d)
                            }
                        }
                    },
                    dec_exact_depth: if dec_exact_acc.is_empty() {
                        quote! { ::core::option::Option::Some(1u8) }
                    } else {
                        quote! {
                            {
                                let mut __ed = ::core::option::Option::Some(0u8);
                                #(#dec_exact_acc)*
                                #raf::internal::wire_buf::inc_exact_depth(__ed)
                            }
                        }
                    },
                    zst_work_units: quote! {
                        if ::core::matches!(
                            <Self as #raf::WireDecode>::FIXED_WIRE_SIZE,
                            ::core::option::Option::Some(0usize)
                        ) {
                            let mut __u = 0usize;
                            #(#zst_acc)*
                            if __u == 0usize { 1usize } else { __u }
                        } else {
                            0usize
                        }
                    },
                    size_hint_body: quote! {
                        if let ::core::option::Option::Some(__fixed) =
                            <Self as #raf::WireEncode>::FIXED_WIRE_SIZE
                        {
                            return __fixed;
                        }
                        0usize #(.saturating_add(#hint_exprs))*
                    },
                    encode_body: quote! {
                        if let ::core::option::Option::Some(__fixed) =
                            <Self as #raf::WireEncode>::FIXED_WIRE_SIZE
                        {
                            if __fixed == 0usize {
                                let __units = <Self as #raf::WireEncode>::ENCODE_ZST_WORK_UNITS;
                                __raf_ctx.consume_zst_budget(
                                    if __units == 0usize { 1usize } else { __units },
                                )?;
                            }
                            __raf_ctx.check_fixed_depth(
                                <Self as #raf::WireEncode>::ENCODE_FIXED_WIRE_DEPTH,
                            )?;
                            __raf_ctx.check_additional_budget(__raf_dst, __fixed)?;
                            #raf::internal::wire_buf::write_fixed_with(
                                __raf_dst,
                                __fixed,
                                |__raf_w| {
                                    <Self as #raf::WireEncode>::wire_encode_fixed(self, __raf_w);
                                },
                            );
                            return ::core::result::Result::Ok(());
                        }
                        if let ::core::option::Option::Some(__exact_d) =
                            <Self as #raf::WireEncode>::EXACT_ENCODE_DEPTH
                        {
                            __raf_ctx.check_fixed_depth(__exact_d)?;
                            return { #enc_body_inner };
                        }
                        __raf_ctx.enter_nested(|__raf_ctx| {
                            #enc_body_inner
                        })
                    },
                    encode_fixed_body: Some(quote! {
                        let _ = __raf_w;
                        #(#enc_fixed_stmts)*
                    }),
                    decode_body: quote! {
                        if let ::core::option::Option::Some(__fixed) =
                            <Self as #raf::WireDecode>::FIXED_WIRE_SIZE
                        {
                            if __fixed == 0usize {
                                let __units = <Self as #raf::WireDecode>::ZST_WORK_UNITS;
                                __raf_ctx.consume_zst_budget(
                                    if __units == 0usize { 1usize } else { __units },
                                )?;
                            }
                            __raf_ctx.check_fixed_depth(
                                <Self as #raf::WireDecode>::FIXED_WIRE_DEPTH,
                            )?;
                            let mut __raf_r =
                                #raf::internal::wire_buf::FixedBufReader::take(__raf_src, __fixed)?;
                            return <Self as #raf::WireDecode>::wire_decode_fixed(&mut __raf_r);
                        }
                        if let ::core::option::Option::Some(__exact_d) =
                            <Self as #raf::WireDecode>::EXACT_DECODE_DEPTH
                        {
                            __raf_ctx.check_fixed_depth(__exact_d)?;
                            return { #dec_body_inner };
                        }
                        __raf_ctx.enter_nested(|__raf_ctx| {
                            #dec_body_inner
                        })
                    },
                    decode_fixed_body: Some(quote! {
                        let _ = __raf_r;
                        #(#dec_fixed_stmts)*
                        ::core::result::Result::Ok(Self(#(#bindings,)*))
                    }),
                    min_wire_bytes: quote! { 0usize #(.saturating_add(#min_exprs))* },
                }
            }
        },
        Data::Enum(de) => {
            if de.variants.is_empty() {
                return Err(syn::Error::new_spanned(
                    ident,
                    "#[derive(WireCodec)] does not support uninhabited empty enums",
                ));
            }
            for variant in &de.variants {
                if let Some((_, expr)) = &variant.discriminant {
                    return Err(syn::Error::new_spanned(
                        expr,
                        "#[derive(WireCodec)] encodes enum variants by declaration ordinal and does not support explicit discriminants",
                    ));
                }
            }
            let use_u8_tag = de.variants.len() <= 256;
            let tag_bytes: usize = if use_u8_tag { 1 } else { 4 };
            let all_unit = de.variants.iter().all(|v| matches!(v.fields, Fields::Unit));

            let mut hint_arms = Vec::with_capacity(de.variants.len());
            let mut enc_arms = Vec::with_capacity(de.variants.len());
            let mut enc_tail_arms = Vec::with_capacity(de.variants.len());
            let mut detach_len_arms = Vec::with_capacity(de.variants.len());
            let mut variant_may_detach = Vec::with_capacity(de.variants.len());
            let mut variant_enc_leaf_checks = Vec::with_capacity(de.variants.len());
            let mut variant_dec_leaf_checks = Vec::with_capacity(de.variants.len());
            let mut enc_fixed_arms = Vec::with_capacity(de.variants.len());
            let mut dec_arms = Vec::with_capacity(de.variants.len());
            let mut variant_min_wire_exprs = Vec::with_capacity(de.variants.len());

            for (v_idx, variant) in de.variants.iter().enumerate() {
                let field_min_expr = |fty: &Type| -> TokenStream {
                    let idents = type_token_idents(fty);
                    if attrs.variable_only
                        || idents.contains(&self_name)
                        || idents.contains("Self")
                        || contains_direct_box(fty)
                    {
                        // Avoid const-eval cycles on self-recursive or mutually
                        // recursive boxed enums (`Box<Self>`, `Box<Other>`, `R2-BUG-08`).
                        quote! { 0usize }
                    } else {
                        quote! { <#fty as #raf::WireDecode>::MIN_WIRE_BYTES }
                    }
                };
                match &variant.fields {
                    Fields::Unit => variant_min_wire_exprs.push(quote! { 0usize }),
                    Fields::Unnamed(u) => {
                        let fmins = u
                            .unnamed
                            .iter()
                            .map(|f| field_min_expr(&f.ty))
                            .collect::<Vec<_>>();
                        variant_min_wire_exprs.push(quote! { 0usize #(.saturating_add(#fmins))* });
                    }
                    Fields::Named(n) => {
                        let fmins = n
                            .named
                            .iter()
                            .map(|f| field_min_expr(&f.ty))
                            .collect::<Vec<_>>();
                        variant_min_wire_exprs.push(quote! { 0usize #(.saturating_add(#fmins))* });
                    }
                }
                let v_ident = &variant.ident;
                let tag_u8 = v_idx as u8;
                let tag_u32 = v_idx as u32;
                let put_tag = if use_u8_tag {
                    quote! { #raf::internal::wire_buf::put_u8(__raf_dst, #tag_u8); }
                } else {
                    quote! { #raf::internal::wire_buf::put_u32_le(__raf_dst, #tag_u32); }
                };
                let put_tag_fixed = if use_u8_tag {
                    quote! { __raf_w.put_u8(#tag_u8); }
                } else {
                    quote! { __raf_w.put_u32_le(#tag_u32); }
                };
                let tag_pat = if use_u8_tag {
                    quote! { #tag_u8 }
                } else {
                    quote! { #tag_u32 }
                };

                match &variant.fields {
                    Fields::Unit => {
                        hint_arms.push(quote! { Self::#v_ident => #tag_bytes });
                        detach_len_arms.push(quote! { Self::#v_ident => 0usize });
                        enc_arms.push(quote! {
                            Self::#v_ident => {
                                __raf_ctx.check_additional_budget(__raf_dst, #tag_bytes)?;
                                #put_tag
                            }
                        });
                        enc_tail_arms.push(quote! {
                            Self::#v_ident => {
                                __raf_ctx.check_additional_budget(__raf_dst, #tag_bytes)?;
                                #put_tag
                            }
                        });
                        if all_unit {
                            enc_fixed_arms.push(quote! {
                                Self::#v_ident => {
                                    #put_tag_fixed
                                }
                            });
                        }
                        dec_arms.push(quote! {
                            #tag_pat => ::core::result::Result::Ok(Self::#v_ident)
                        });
                    }
                    Fields::Unnamed(unnamed) => {
                        let vn = unnamed.unnamed.len();
                        let mut binds = Vec::with_capacity(vn);
                        let mut hints = Vec::with_capacity(vn);
                        let mut encs = Vec::with_capacity(vn);
                        let mut encs_tail = Vec::with_capacity(vn);
                        let mut enc_fixed = Vec::with_capacity(vn);
                        let mut decs = Vec::with_capacity(vn);
                        let mut dec_fixed = Vec::with_capacity(vn);
                        let mut enc_fixed_acc = Vec::with_capacity(vn);
                        let mut dec_fixed_acc = Vec::with_capacity(vn);
                        let mut enc_depth_acc = Vec::with_capacity(vn);
                        let mut depth_acc = Vec::with_capacity(vn);
                        let mut var_enc_leaf_ok = Vec::with_capacity(vn);
                        let mut var_dec_leaf_ok = Vec::with_capacity(vn);
                        let mut last_bind_ty: Option<(Ident, &Type)> = None;

                        for (fi, f) in unnamed.unnamed.iter().enumerate() {
                            let bind = format_ident!("__raf_v_{fi}");
                            let fty = &f.ty;
                            let is_last = fi + 1 == vn;
                            binds.push(bind.clone());
                            hints.push(quote! { #raf::WireEncode::wire_size_hint(#bind) });
                            encs.push(quote! { #raf::WireEncode::wire_encode(#bind, __raf_dst, __raf_ctx)?; });
                            if is_last {
                                encs_tail.push(quote! { #raf::WireEncode::wire_encode_tail(#bind, __raf_dst, __raf_ctx)?; });
                            } else {
                                encs_tail.push(quote! { #raf::WireEncode::wire_encode(#bind, __raf_dst, __raf_ctx)?; });
                            }
                            enc_fixed.push(quote! {
                                <#fty as #raf::WireEncode>::wire_encode_fixed(#bind, __raf_w);
                            });
                            decs.push(quote! {
                                let #bind = <#fty as #raf::WireDecode>::wire_decode(__raf_src, __raf_ctx)?;
                            });
                            dec_fixed.push(quote! {
                                let #bind = <#fty as #raf::WireDecode>::wire_decode_fixed(&mut __raf_r)?;
                            });
                            let __v_ids = type_token_idents(fty);
                            if attrs.variable_only
                                || __v_ids.contains(&self_name)
                                || __v_ids.contains("Self")
                                || contains_direct_box(fty)
                            {
                                enc_fixed_acc
                                    .push(quote! { __acc = ::core::option::Option::None; });
                                dec_fixed_acc
                                    .push(quote! { __acc = ::core::option::Option::None; });
                                var_enc_leaf_ok.push(quote! { false });
                                var_dec_leaf_ok.push(quote! { false });
                            } else {
                                if is_last {
                                    last_bind_ty = Some((bind.clone(), fty));
                                }
                                var_enc_leaf_ok.push(quote! {
                                    ::core::matches!(
                                        <#fty as #raf::WireEncode>::EXACT_ENCODE_DEPTH,
                                        ::core::option::Option::Some(0u8)
                                    )
                                });
                                var_dec_leaf_ok.push(quote! {
                                    ::core::matches!(
                                        <#fty as #raf::WireDecode>::EXACT_DECODE_DEPTH,
                                        ::core::option::Option::Some(0u8)
                                    )
                                });
                                enc_fixed_acc.push(quote! {
                                    __acc = #raf::internal::wire_buf::sum_fixed_size(
                                        __acc,
                                        <#fty as #raf::WireEncode>::FIXED_WIRE_SIZE,
                                    );
                                });
                                dec_fixed_acc.push(quote! {
                                    __acc = #raf::internal::wire_buf::sum_fixed_size(
                                        __acc,
                                        <#fty as #raf::WireDecode>::FIXED_WIRE_SIZE,
                                    );
                                });
                                enc_depth_acc.push(quote! {
                                    __d = #raf::internal::wire_buf::max_depth(
                                        __d,
                                        <#fty as #raf::WireEncode>::ENCODE_FIXED_WIRE_DEPTH,
                                    );
                                });
                                depth_acc.push(quote! {
                                    __d = #raf::internal::wire_buf::max_depth(
                                        __d,
                                        <#fty as #raf::WireDecode>::FIXED_WIRE_DEPTH,
                                    );
                                });
                            }
                        }

                        variant_enc_leaf_checks.push(quote! { (true #(&& #var_enc_leaf_ok)*) });
                        variant_dec_leaf_checks.push(quote! { (true #(&& #var_dec_leaf_ok)*) });
                        if let Some((ref last_b, last_ty)) = last_bind_ty {
                            variant_may_detach
                                .push(quote! { <#last_ty as #raf::WireEncode>::MAY_DETACH_TAIL });
                            let detach_pats: Vec<TokenStream> = binds
                                .iter()
                                .map(|b| {
                                    if b == last_b {
                                        quote! { #b }
                                    } else {
                                        quote! { _ }
                                    }
                                })
                                .collect();
                            detach_len_arms.push(quote! {
                                Self::#v_ident(#(#detach_pats),*) => {
                                    #raf::WireEncode::wire_detached_tail_len(#last_b)
                                }
                            });
                        } else {
                            detach_len_arms.push(quote! { Self::#v_ident(..) => 0usize });
                        }
                        hint_arms.push(quote! {
                            Self::#v_ident(#(#binds),*) => #tag_bytes #(.saturating_add(#hints))*
                        });
                        enc_arms.push(quote! {
                            Self::#v_ident(#(#binds),*) => {
                                let __fixed_opt: ::core::option::Option<usize> = {
                                    let mut __acc = ::core::option::Option::Some(0usize);
                                    #(#enc_fixed_acc)*
                                    __acc
                                };
                                if let ::core::option::Option::Some(__payload_fixed) = __fixed_opt
                                    && __payload_fixed > 0usize
                                {
                                    let __depth: u8 = {
                                        let mut __d = 0u8;
                                        #(#enc_depth_acc)*
                                        __d
                                    };
                                    __raf_ctx.check_fixed_depth(__depth)?;
                                    let __total = (#tag_bytes).saturating_add(__payload_fixed);
                                    __raf_ctx.check_additional_budget(__raf_dst, __total)?;
                                    #raf::internal::wire_buf::write_fixed_with(
                                        __raf_dst,
                                        __total,
                                        |__raf_w| {
                                            #put_tag_fixed
                                            #(#enc_fixed)*
                                        },
                                    );
                                } else {
                                    __raf_ctx.check_additional_budget(__raf_dst, #tag_bytes)?;
                                    __raf_ctx.reserve_unplanned(__raf_dst, || #tag_bytes #(.saturating_add(#hints))*);
                                    #put_tag
                                    #(#encs)*
                                    __raf_ctx.check_frame_budget(__raf_dst)?;
                                }
                            }
                        });
                        enc_tail_arms.push(quote! {
                            Self::#v_ident(#(#binds),*) => {
                                let __fixed_opt: ::core::option::Option<usize> = {
                                    let mut __acc = ::core::option::Option::Some(0usize);
                                    #(#enc_fixed_acc)*
                                    __acc
                                };
                                if let ::core::option::Option::Some(__payload_fixed) = __fixed_opt
                                    && __payload_fixed > 0usize
                                {
                                    let __depth: u8 = {
                                        let mut __d = 0u8;
                                        #(#enc_depth_acc)*
                                        __d
                                    };
                                    __raf_ctx.check_fixed_depth(__depth)?;
                                    let __total = (#tag_bytes).saturating_add(__payload_fixed);
                                    __raf_ctx.check_additional_budget(__raf_dst, __total)?;
                                    #raf::internal::wire_buf::write_fixed_with(
                                        __raf_dst,
                                        __total,
                                        |__raf_w| {
                                            #put_tag_fixed
                                            #(#enc_fixed)*
                                        },
                                    );
                                } else {
                                    __raf_ctx.check_additional_budget(__raf_dst, #tag_bytes)?;
                                    __raf_ctx.reserve_unplanned(__raf_dst, || #tag_bytes #(.saturating_add(#hints))*);
                                    #put_tag
                                    #(#encs_tail)*
                                    __raf_ctx.check_frame_budget(__raf_dst)?;
                                }
                            }
                        });
                        dec_arms.push(quote! {
                            #tag_pat => {
                                let __fixed_opt: ::core::option::Option<usize> = {
                                    let mut __acc = ::core::option::Option::Some(0usize);
                                    #(#dec_fixed_acc)*
                                    __acc
                                };
                                if let ::core::option::Option::Some(__fixed) = __fixed_opt
                                    && __fixed > 0usize
                                {
                                    let __depth: u8 = {
                                        let mut __d = 0u8;
                                        #(#depth_acc)*
                                        __d
                                    };
                                    __raf_ctx.check_fixed_depth(__depth)?;
                                    let mut __raf_r = #raf::internal::wire_buf::FixedBufReader::take(
                                        __raf_src,
                                        __fixed,
                                    )?;
                                    #(#dec_fixed)*
                                    ::core::result::Result::Ok(Self::#v_ident(#(#binds),*))
                                } else {
                                    #(#decs)*
                                    ::core::result::Result::Ok(Self::#v_ident(#(#binds),*))
                                }
                            }
                        });
                    }
                    Fields::Named(named) => {
                        let vn = named.named.len();
                        let mut pat_fields = Vec::with_capacity(vn);
                        let mut init_fields = Vec::with_capacity(vn);
                        let mut hints = Vec::with_capacity(vn);
                        let mut encs = Vec::with_capacity(vn);
                        let mut encs_tail = Vec::with_capacity(vn);
                        let mut enc_fixed = Vec::with_capacity(vn);
                        let mut decs = Vec::with_capacity(vn);
                        let mut dec_fixed = Vec::with_capacity(vn);
                        let mut enc_fixed_acc = Vec::with_capacity(vn);
                        let mut dec_fixed_acc = Vec::with_capacity(vn);
                        let mut enc_depth_acc = Vec::with_capacity(vn);
                        let mut depth_acc = Vec::with_capacity(vn);
                        let mut var_enc_leaf_ok = Vec::with_capacity(vn);
                        let mut var_dec_leaf_ok = Vec::with_capacity(vn);
                        let mut last_named_ty: Option<(&Ident, Ident, &Type)> = None;

                        for (fi, f) in named.named.iter().enumerate() {
                            let fname = f.ident.as_ref().expect("named field");
                            let bind = format_ident!("__raf_f_{fi}");
                            let fty = &f.ty;
                            let is_last = fi + 1 == vn;
                            pat_fields.push(quote! { #fname: #bind });
                            init_fields.push(quote! { #fname: #bind });
                            hints.push(quote! { #raf::WireEncode::wire_size_hint(#bind) });
                            encs.push(quote! { #raf::WireEncode::wire_encode(#bind, __raf_dst, __raf_ctx)?; });
                            if is_last {
                                encs_tail.push(quote! { #raf::WireEncode::wire_encode_tail(#bind, __raf_dst, __raf_ctx)?; });
                            } else {
                                encs_tail.push(quote! { #raf::WireEncode::wire_encode(#bind, __raf_dst, __raf_ctx)?; });
                            }
                            enc_fixed.push(quote! {
                                <#fty as #raf::WireEncode>::wire_encode_fixed(#bind, __raf_w);
                            });
                            decs.push(quote! {
                                let #bind = <#fty as #raf::WireDecode>::wire_decode(__raf_src, __raf_ctx)?;
                            });
                            dec_fixed.push(quote! {
                                let #bind = <#fty as #raf::WireDecode>::wire_decode_fixed(&mut __raf_r)?;
                            });
                            let __v_ids = type_token_idents(fty);
                            if attrs.variable_only
                                || __v_ids.contains(&self_name)
                                || __v_ids.contains("Self")
                                || contains_direct_box(fty)
                            {
                                enc_fixed_acc
                                    .push(quote! { __acc = ::core::option::Option::None; });
                                dec_fixed_acc
                                    .push(quote! { __acc = ::core::option::Option::None; });
                                var_enc_leaf_ok.push(quote! { false });
                                var_dec_leaf_ok.push(quote! { false });
                            } else {
                                if is_last {
                                    last_named_ty = Some((fname, bind.clone(), fty));
                                }
                                var_enc_leaf_ok.push(quote! {
                                    ::core::matches!(
                                        <#fty as #raf::WireEncode>::EXACT_ENCODE_DEPTH,
                                        ::core::option::Option::Some(0u8)
                                    )
                                });
                                var_dec_leaf_ok.push(quote! {
                                    ::core::matches!(
                                        <#fty as #raf::WireDecode>::EXACT_DECODE_DEPTH,
                                        ::core::option::Option::Some(0u8)
                                    )
                                });
                                enc_fixed_acc.push(quote! {
                                    __acc = #raf::internal::wire_buf::sum_fixed_size(
                                        __acc,
                                        <#fty as #raf::WireEncode>::FIXED_WIRE_SIZE,
                                    );
                                });
                                dec_fixed_acc.push(quote! {
                                    __acc = #raf::internal::wire_buf::sum_fixed_size(
                                        __acc,
                                        <#fty as #raf::WireDecode>::FIXED_WIRE_SIZE,
                                    );
                                });
                                enc_depth_acc.push(quote! {
                                    __d = #raf::internal::wire_buf::max_depth(
                                        __d,
                                        <#fty as #raf::WireEncode>::ENCODE_FIXED_WIRE_DEPTH,
                                    );
                                });
                                depth_acc.push(quote! {
                                    __d = #raf::internal::wire_buf::max_depth(
                                        __d,
                                        <#fty as #raf::WireDecode>::FIXED_WIRE_DEPTH,
                                    );
                                });
                            }
                        }

                        variant_enc_leaf_checks.push(quote! { (true #(&& #var_enc_leaf_ok)*) });
                        variant_dec_leaf_checks.push(quote! { (true #(&& #var_dec_leaf_ok)*) });
                        if let Some((last_fname, ref last_b, last_ty)) = last_named_ty {
                            variant_may_detach
                                .push(quote! { <#last_ty as #raf::WireEncode>::MAY_DETACH_TAIL });
                            detach_len_arms.push(quote! {
                                Self::#v_ident { #last_fname: #last_b, .. } => {
                                    #raf::WireEncode::wire_detached_tail_len(#last_b)
                                }
                            });
                        } else {
                            detach_len_arms.push(quote! { Self::#v_ident { .. } => 0usize });
                        }
                        hint_arms.push(quote! {
                            Self::#v_ident { #(#pat_fields),* } => #tag_bytes #(.saturating_add(#hints))*
                        });
                        enc_arms.push(quote! {
                            Self::#v_ident { #(#pat_fields),* } => {
                                let __fixed_opt: ::core::option::Option<usize> = {
                                    let mut __acc = ::core::option::Option::Some(0usize);
                                    #(#enc_fixed_acc)*
                                    __acc
                                };
                                if let ::core::option::Option::Some(__payload_fixed) = __fixed_opt
                                    && __payload_fixed > 0usize
                                {
                                    let __depth: u8 = {
                                        let mut __d = 0u8;
                                        #(#enc_depth_acc)*
                                        __d
                                    };
                                    __raf_ctx.check_fixed_depth(__depth)?;
                                    let __total = (#tag_bytes).saturating_add(__payload_fixed);
                                    __raf_ctx.check_additional_budget(__raf_dst, __total)?;
                                    #raf::internal::wire_buf::write_fixed_with(
                                        __raf_dst,
                                        __total,
                                        |__raf_w| {
                                            #put_tag_fixed
                                            #(#enc_fixed)*
                                        },
                                    );
                                } else {
                                    __raf_ctx.check_additional_budget(__raf_dst, #tag_bytes)?;
                                    __raf_ctx.reserve_unplanned(__raf_dst, || #tag_bytes #(.saturating_add(#hints))*);
                                    #put_tag
                                    #(#encs)*
                                    __raf_ctx.check_frame_budget(__raf_dst)?;
                                }
                            }
                        });
                        enc_tail_arms.push(quote! {
                            Self::#v_ident { #(#pat_fields),* } => {
                                let __fixed_opt: ::core::option::Option<usize> = {
                                    let mut __acc = ::core::option::Option::Some(0usize);
                                    #(#enc_fixed_acc)*
                                    __acc
                                };
                                if let ::core::option::Option::Some(__payload_fixed) = __fixed_opt
                                    && __payload_fixed > 0usize
                                {
                                    let __depth: u8 = {
                                        let mut __d = 0u8;
                                        #(#enc_depth_acc)*
                                        __d
                                    };
                                    __raf_ctx.check_fixed_depth(__depth)?;
                                    let __total = (#tag_bytes).saturating_add(__payload_fixed);
                                    __raf_ctx.check_additional_budget(__raf_dst, __total)?;
                                    #raf::internal::wire_buf::write_fixed_with(
                                        __raf_dst,
                                        __total,
                                        |__raf_w| {
                                            #put_tag_fixed
                                            #(#enc_fixed)*
                                        },
                                    );
                                } else {
                                    __raf_ctx.check_additional_budget(__raf_dst, #tag_bytes)?;
                                    __raf_ctx.reserve_unplanned(__raf_dst, || #tag_bytes #(.saturating_add(#hints))*);
                                    #put_tag
                                    #(#encs_tail)*
                                    __raf_ctx.check_frame_budget(__raf_dst)?;
                                }
                            }
                        });
                        dec_arms.push(quote! {
                            #tag_pat => {
                                let __fixed_opt: ::core::option::Option<usize> = {
                                    let mut __acc = ::core::option::Option::Some(0usize);
                                    #(#dec_fixed_acc)*
                                    __acc
                                };
                                if let ::core::option::Option::Some(__fixed) = __fixed_opt
                                    && __fixed > 0usize
                                {
                                    let __depth: u8 = {
                                        let mut __d = 0u8;
                                        #(#depth_acc)*
                                        __d
                                    };
                                    __raf_ctx.check_fixed_depth(__depth)?;
                                    let mut __raf_r = #raf::internal::wire_buf::FixedBufReader::take(
                                        __raf_src,
                                        __fixed,
                                    )?;
                                    #(#dec_fixed)*
                                    ::core::result::Result::Ok(Self::#v_ident { #(#init_fields),* })
                                } else {
                                    #(#decs)*
                                    ::core::result::Result::Ok(Self::#v_ident { #(#init_fields),* })
                                }
                            }
                        });
                    }
                }
            }

            let read_tag = if use_u8_tag {
                quote! { #raf::internal::wire_buf::get_u8(__raf_src)? }
            } else {
                quote! { #raf::internal::wire_buf::get_u32_le(__raf_src)? }
            };
            let read_tag_fixed = if use_u8_tag {
                quote! { __raf_r.get_u8() }
            } else {
                quote! { __raf_r.get_u32_le() }
            };

            let tag_exhaustive = use_u8_tag && de.variants.len() == 256;
            let fallback_arm = if tag_exhaustive {
                quote! {}
            } else {
                quote! {
                    __other => ::core::result::Result::Err(#raf::ActorError::with_message(
                        #raf::ErrorCode::SerializationFailed,
                        ::std::format!("unknown wire enum discriminant: {__other}"),
                    )),
                }
            };

            if all_unit && !attrs.variable_only {
                WireCodecExpansion {
                    enc_min_wire_bytes: quote! { #tag_bytes },
                    enc_fixed_size: quote! { ::core::option::Option::Some(#tag_bytes) },
                    enc_fixed_depth: quote! { 1u8 },
                    enc_exact_depth: quote! { ::core::option::Option::Some(1u8) },
                    enc_zst_work_units: quote! { 0usize },
                    may_detach_tail: quote! { false },
                    may_have_bulk_align: quote! { false },
                    detached_tail_len_body: None,
                    bulk_align_hint_body: None,
                    encode_tail_body: None,
                    dec_fixed_size: quote! { ::core::option::Option::Some(#tag_bytes) },
                    dec_fixed_depth: quote! { 1u8 },
                    dec_exact_depth: quote! { ::core::option::Option::Some(1u8) },
                    zst_work_units: quote! { 0usize },
                    size_hint_body: quote! { #tag_bytes },
                    encode_body: quote! {
                        __raf_ctx.check_fixed_depth(1u8)?;
                        __raf_ctx.check_additional_budget(__raf_dst, #tag_bytes)?;
                        #raf::internal::wire_buf::write_fixed_with(
                            __raf_dst,
                            #tag_bytes,
                            |__raf_w| {
                                <Self as #raf::WireEncode>::wire_encode_fixed(self, __raf_w);
                            },
                        );
                        ::core::result::Result::Ok(())
                    },
                    encode_fixed_body: Some(quote! {
                        match self {
                            #(#enc_fixed_arms)*
                        }
                    }),
                    decode_body: quote! {
                        __raf_ctx.check_fixed_depth(1u8)?;
                        let mut __raf_r =
                            #raf::internal::wire_buf::FixedBufReader::take(__raf_src, #tag_bytes)?;
                        <Self as #raf::WireDecode>::wire_decode_fixed(&mut __raf_r)
                    },
                    decode_fixed_body: Some(quote! {
                        let __tag = #read_tag_fixed;
                        match __tag {
                            #(#dec_arms,)*
                            #fallback_arm
                        }
                    }),
                    min_wire_bytes: quote! { #tag_bytes },
                }
            } else {
                let enum_may_detach = if variant_may_detach.is_empty() {
                    quote! { false }
                } else {
                    quote! { false #(|| #variant_may_detach)* }
                };
                WireCodecExpansion {
                    enc_min_wire_bytes: quote! { #tag_bytes },
                    enc_fixed_size: quote! { ::core::option::Option::None },
                    enc_fixed_depth: quote! { 0u8 },
                    enc_exact_depth: quote! {
                        if true #(&& #variant_enc_leaf_checks)* {
                            ::core::option::Option::Some(1u8)
                        } else {
                            ::core::option::Option::None
                        }
                    },
                    enc_zst_work_units: quote! { 0usize },
                    may_detach_tail: enum_may_detach,
                    may_have_bulk_align: quote! { false },
                    detached_tail_len_body: if variant_may_detach.is_empty() {
                        None
                    } else {
                        Some(quote! {
                            if <Self as #raf::WireEncode>::MAY_DETACH_TAIL {
                                match self {
                                    #(#detach_len_arms,)*
                                }
                            } else {
                                0usize
                            }
                        })
                    },
                    bulk_align_hint_body: None,
                    encode_tail_body: if variant_may_detach.is_empty() {
                        None
                    } else {
                        Some(quote! {
                            if !<Self as #raf::WireEncode>::MAY_DETACH_TAIL {
                                return <Self as #raf::WireEncode>::wire_encode(
                                    self,
                                    __raf_dst,
                                    __raf_ctx,
                                );
                            }
                            if let ::core::option::Option::Some(__exact_d) =
                                <Self as #raf::WireEncode>::EXACT_ENCODE_DEPTH
                            {
                                __raf_ctx.check_fixed_depth(__exact_d)?;
                                match self {
                                    #(#enc_tail_arms)*
                                }
                                return ::core::result::Result::Ok(());
                            }
                            __raf_ctx.enter_nested(|__raf_ctx| {
                                match self {
                                    #(#enc_tail_arms)*
                                }
                                ::core::result::Result::Ok(())
                            })
                        })
                    },
                    dec_fixed_size: quote! { ::core::option::Option::None },
                    dec_fixed_depth: quote! { 0u8 },
                    dec_exact_depth: quote! {
                        if true #(&& #variant_dec_leaf_checks)* {
                            ::core::option::Option::Some(1u8)
                        } else {
                            ::core::option::Option::None
                        }
                    },
                    zst_work_units: quote! { 0usize },
                    size_hint_body: quote! { match self { #(#hint_arms,)* } },
                    encode_body: quote! {
                        if let ::core::option::Option::Some(__exact_d) =
                            <Self as #raf::WireEncode>::EXACT_ENCODE_DEPTH
                        {
                            __raf_ctx.check_fixed_depth(__exact_d)?;
                            match self {
                                #(#enc_arms)*
                            }
                            return ::core::result::Result::Ok(());
                        }
                        __raf_ctx.enter_nested(|__raf_ctx| {
                            match self {
                                #(#enc_arms)*
                            }
                            ::core::result::Result::Ok(())
                        })
                    },
                    encode_fixed_body: None,
                    decode_body: quote! {
                        if let ::core::option::Option::Some(__exact_d) =
                            <Self as #raf::WireDecode>::EXACT_DECODE_DEPTH
                        {
                            __raf_ctx.check_fixed_depth(__exact_d)?;
                            let __tag = #read_tag;
                            return match __tag {
                                #(#dec_arms,)*
                                #fallback_arm
                            };
                        }
                        __raf_ctx.enter_nested(|__raf_ctx| {
                            let __tag = #read_tag;
                            match __tag {
                                #(#dec_arms,)*
                                #fallback_arm
                            }
                        })
                    },
                    decode_fixed_body: None,
                    min_wire_bytes: quote! {
                        {
                            let mut __min = usize::MAX;
                            #(
                                let __v: usize = #variant_min_wire_exprs;
                                if __v < __min {
                                    __min = __v;
                                }
                            )*
                            (#tag_bytes).saturating_add(__min)
                        }
                    },
                }
            }
        }
        Data::Union(_) => {
            return Err(syn::Error::new_spanned(
                ident,
                "#[derive(WireCodec)] does not support unions",
            ));
        }
    };

    let WireCodecExpansion {
        enc_min_wire_bytes,
        mut enc_fixed_size,
        mut enc_fixed_depth,
        mut enc_exact_depth,
        mut enc_zst_work_units,
        mut may_detach_tail,
        mut may_have_bulk_align,
        mut detached_tail_len_body,
        mut bulk_align_hint_body,
        mut encode_tail_body,
        mut dec_fixed_size,
        mut dec_fixed_depth,
        mut dec_exact_depth,
        mut zst_work_units,
        size_hint_body,
        encode_body,
        mut encode_fixed_body,
        decode_body,
        mut decode_fixed_body,
        min_wire_bytes,
    } = exp;
    if attrs.variable_only {
        enc_fixed_size = quote! { ::core::option::Option::None };
        enc_fixed_depth = quote! { 0u8 };
        enc_exact_depth = quote! { ::core::option::Option::None };
        enc_zst_work_units = quote! { 0usize };
        may_detach_tail = quote! { false };
        may_have_bulk_align = quote! { false };
        detached_tail_len_body = None;
        bulk_align_hint_body = None;
        encode_tail_body = None;
        dec_fixed_size = quote! { ::core::option::Option::None };
        dec_fixed_depth = quote! { 0u8 };
        dec_exact_depth = quote! { ::core::option::Option::None };
        zst_work_units = quote! { 0usize };
        encode_fixed_body = None;
        decode_fixed_body = None;
    }

    let detached_tail_len_method = detached_tail_len_body.map(|body| {
        quote! {
            #[inline]
            fn wire_detached_tail_len(&self) -> usize {
                #body
            }
        }
    });
    let bulk_align_hint_method = bulk_align_hint_body.map(|body| {
        quote! {
            #[inline]
            fn wire_bulk_align_hint(&self) -> ::core::option::Option<(usize, u8)> {
                #body
            }
        }
    });
    let encode_tail_method = encode_tail_body.map(|body| {
        quote! {
            #[inline(never)]
            fn wire_encode_tail(
                &self,
                __raf_dst: &mut #raf::internal::BytesMut,
                __raf_ctx: &mut #raf::EncodeCtx<'_>,
            ) -> ::core::result::Result<(), #raf::ActorError> {
                #body
            }
        }
    });
    let encode_fixed_method = encode_fixed_body.map(|body| {
        quote! {
            #[inline(always)]
            fn wire_encode_fixed(&self, __raf_w: &mut #raf::internal::wire_buf::FixedBufWriter<'_>) {
                #body
            }
        }
    });
    let decode_fixed_method = decode_fixed_body.map(|body| {
        quote! {
            #[inline(always)]
            fn wire_decode_fixed(
                __raf_r: &mut #raf::internal::wire_buf::FixedBufReader<'_>,
            ) -> ::core::result::Result<Self, #raf::ActorError> {
                #body
            }
        }
    });

    Ok(quote! {
        impl #enc_impl_g #raf::WireEncode for #ident #ty_g #enc_where {
            const ENCODE_MIN_WIRE_BYTES: usize = #enc_min_wire_bytes;
            const FIXED_WIRE_SIZE: ::core::option::Option<usize> = #enc_fixed_size;
            const ENCODE_FIXED_WIRE_DEPTH: u8 = #enc_fixed_depth;
            const EXACT_ENCODE_DEPTH: ::core::option::Option<u8> = #enc_exact_depth;
            const ENCODE_ZST_WORK_UNITS: usize = #enc_zst_work_units;
            const MAY_DETACH_TAIL: bool = #may_detach_tail;
            const MAY_HAVE_BULK_ALIGN: bool = #may_have_bulk_align;

            #[inline]
            fn wire_size_hint(&self) -> usize {
                #size_hint_body
            }

            #detached_tail_len_method
            #bulk_align_hint_method

            #[inline]
            fn wire_encode(
                &self,
                __raf_dst: &mut #raf::internal::BytesMut,
                __raf_ctx: &mut #raf::EncodeCtx<'_>,
            ) -> ::core::result::Result<(), #raf::ActorError> {
                #encode_body
            }

            #encode_tail_method
            #encode_fixed_method
        }

        impl #dec_impl_g #raf::WireDecode for #ident #ty_g #dec_where {
            const MIN_WIRE_BYTES: usize = #min_wire_bytes;
            const FIXED_WIRE_SIZE: ::core::option::Option<usize> = #dec_fixed_size;
            const FIXED_WIRE_DEPTH: u8 = #dec_fixed_depth;
            const EXACT_DECODE_DEPTH: ::core::option::Option<u8> = #dec_exact_depth;
            const ZST_WORK_UNITS: usize = #zst_work_units;

            #[inline]
            fn wire_decode(
                __raf_src: &mut &[u8],
                __raf_ctx: &mut #raf::DecodeCtx<'_>,
            ) -> ::core::result::Result<Self, #raf::ActorError> {
                #decode_body
            }

            #decode_fixed_method
        }
    })
}
