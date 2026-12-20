//! Code generation for `Protocol`, `OneWayMessage<P>`, `RequestMessage<P>`,
//! `BroadcastPayload<P>`, compile-time collision/size assertions, and variant
//! metadata helpers.

use proc_macro2::TokenStream;
use quote::{format_ident, quote};

use crate::codegen_blocking::{blocking_enum_ident, generate_into_blocking_body};
use crate::hash::stable_protocol_id;
use crate::parse::{
    CodecSpec, MailboxPolicySpec, OneWayFields, ProtocolSpec, RemoteMode, VariantIdSpec,
    VariantKind,
};

/// Generates the `Protocol` trait implementation, message marker traits,
/// compile-time `VariantId` collision check, and optional `max_inline_size`
/// static assertion.
pub(crate) fn generate_protocol_impls(spec: &ProtocolSpec) -> TokenStream {
    let raf = &spec.crate_path;
    let enum_ident = &spec.ident;
    let version = spec.version;
    let min_compatible_version = spec.min_compatible_version;

    let (wire_name_expr, protocol_id_expr) = match &spec.wire_name {
        Some(name) => {
            let pid = stable_protocol_id(name);
            (quote! { #name }, quote! { #raf::ProtocolId::new(#pid) })
        }
        None => {
            let ident_str = enum_ident.to_string();
            (
                quote! { ::core::concat!(::core::module_path!(), "::", #ident_str) },
                quote! { #raf::stable_protocol_id(<Self as #raf::Protocol>::WIRE_NAME) },
            )
        }
    };

    let codec_id_expr = match spec.codec {
        CodecSpec::Wincode => quote! { #raf::CodecId::WINCODE },
        CodecSpec::SerdeWincode => quote! { #raf::CodecId::WINCODE_SERDE },
        CodecSpec::RafBinary => quote! { #raf::CodecId::RAF_BINARY },
        CodecSpec::Custom(id) => quote! { #raf::CodecId::new(#id) },
    };

    let mailbox_policy_expr = match spec.mailbox_policy {
        MailboxPolicySpec::StrictFifo => quote! { #raf::MailboxPolicy::StrictFifo },
        MailboxPolicySpec::BoundedRing(cap) => quote! { #raf::MailboxPolicy::BoundedRing(#cap) },
        MailboxPolicySpec::UnorderedSharded => quote! { #raf::MailboxPolicy::UnorderedSharded },
    };

    // Per-variant VariantId expressions, match arms, and message trait impls
    let mut variant_id_u32_exprs = Vec::with_capacity(spec.variants.len());
    let mut variant_id_consts = Vec::with_capacity(spec.variants.len());
    let mut reply_variant_id_consts = Vec::new();
    let mut variant_id_match_arms = Vec::with_capacity(spec.variants.len());
    let mut variant_name_match_arms = Vec::with_capacity(spec.variants.len());
    let mut is_broadcast_match_arms = Vec::with_capacity(spec.variants.len());
    let mut is_request_match_arms = Vec::with_capacity(spec.variants.len());
    let mut message_trait_impls = Vec::new();
    let mut remote_request_impls = Vec::new();
    let mut remote_reply_encode_arms = Vec::new();
    let mut remote_reply_plan_arms = Vec::new();
    let mut payload_encode_arms = Vec::new();
    let mut payload_plan_arms = Vec::new();
    let mut payload_decode_arms = Vec::new();
    // Single dynamic values reserve inside wire_encode. Only multi-field
    // variants need to compute an aggregate hint here.
    let is_wincode = matches!(spec.codec, CodecSpec::Wincode);
    let is_raf_binary = matches!(spec.codec, CodecSpec::RafBinary);
    let has_remote_bridge = spec.remote_mode != RemoteMode::None;
    let derive_remote = spec.remote_mode == RemoteMode::Auto;

    for (var_idx, variant) in spec.variants.iter().enumerate() {
        let var_ident = &variant.ident;
        let var_name_str = var_ident.to_string();
        let vid_const_ident = format_ident!("__RAF_VID_{var_idx}");

        let vid_expr = match variant.variant_id {
            VariantIdSpec::Fixed(id) => quote! { #raf::VariantId::new(#id) },
            VariantIdSpec::DerivedFromWireName => quote! {
                #raf::stable_variant_id(
                    <#enum_ident as #raf::Protocol>::WIRE_NAME,
                    #var_name_str,
                )
            },
        };
        variant_id_u32_exprs.push(quote! { (#vid_expr).as_u32() });
        variant_id_consts.push(quote! {
            const #vid_const_ident: u32 = (#vid_expr).as_u32();
        });

        let pat = match &variant.kind {
            VariantKind::Request { .. } => quote! { Self::#var_ident(_) },
            VariantKind::Broadcast { inner_ty: Some(_) } => quote! { Self::#var_ident(_) },
            VariantKind::Broadcast { inner_ty: None } => quote! { Self::#var_ident },
            VariantKind::OneWay {
                fields: OneWayFields::Unit,
            } => quote! { Self::#var_ident },
            VariantKind::OneWay {
                fields: OneWayFields::SingleTuple(_),
            } => quote! { Self::#var_ident(_) },
            VariantKind::OneWay {
                fields: OneWayFields::MultiTuple(_),
            } => quote! { Self::#var_ident(..) },
            VariantKind::OneWay {
                fields: OneWayFields::Named(_),
            } => quote! { Self::#var_ident { .. } },
        };
        variant_id_match_arms.push(quote! { #pat => #vid_expr });
        variant_name_match_arms.push(quote! { #pat => #var_name_str });
        let is_bc = matches!(variant.kind, VariantKind::Broadcast { .. });
        is_broadcast_match_arms.push(quote! { #pat => #is_bc });
        let is_req = matches!(variant.kind, VariantKind::Request { .. });
        is_request_match_arms.push(quote! { #pat => ::core::option::Option::Some(#is_req) });

        // Native schemas describe a complete variant body. The stable tag
        // travels in the frame header, just as it does for raf_binary.
        if derive_remote && is_wincode {
            if matches!(
                &variant.kind,
                VariantKind::Broadcast { inner_ty: None }
                    | VariantKind::OneWay {
                        fields: OneWayFields::Unit
                    }
            ) {
                payload_plan_arms.push(quote! {
                    Self::#var_ident => #raf::internal::WireEncodePlan::new(
                        ::core::option::Option::Some(0usize),
                        ::core::option::Option::None,
                    )
                });
                payload_encode_arms.push(quote! {
                    Self::#var_ident => ::core::result::Result::Ok(#vid_expr)
                });
                payload_decode_arms.push(quote! {
                    #vid_const_ident if src.is_empty() => ::core::result::Result::Ok(Self::#var_ident)
                });
            } else {
                payload_plan_arms.push(quote! {
                    Self::#var_ident(value) => #raf::WincodeCodec::encode_plan(value)
                });
                payload_encode_arms.push(quote! {
                    Self::#var_ident(value) => {
                        #raf::WincodeCodec::encode(value, dst, ctx)?;
                        ::core::result::Result::Ok(#vid_expr)
                    }
                });
                payload_decode_arms.push(quote! {
                    #vid_const_ident => #raf::WincodeCodec::decode(src, ctx).map(Self::#var_ident)
                });
            }
        }

        match &variant.kind {
            VariantKind::Request {
                req_ty, reply_ty, ..
            } => {
                let remote_decode_method = if has_remote_bridge {
                    quote! {
                        #[inline]
                        fn decode_remote_reply(
                            src: &mut &[u8],
                            ctx: &mut #raf::DecodeCtx<'_>,
                        ) -> ::core::result::Result<Self::Reply, #raf::ActorError> {
                            <Self as #raf::RemoteRequestMessage<#enum_ident>>::decode_reply(src, ctx)
                        }
                    }
                } else {
                    TokenStream::new()
                };

                // Request structs implement RequestMessage<P> ONLY — never OneWayMessage<P>.
                message_trait_impls.push(quote! {
                    impl #raf::RequestMessage<#enum_ident> for #req_ty {
                        type Reply = #reply_ty;
                        const VARIANT_ID: #raf::VariantId = #vid_expr;

                        #[inline]
                        fn into_protocol(self) -> #enum_ident {
                            #enum_ident::#var_ident(self)
                        }

                        #remote_decode_method
                    }
                });

                if derive_remote {
                    let (encode_reply_body, decode_reply_body) = if is_raf_binary {
                        (
                            quote! {
                                if let ::core::option::Option::Some(__fixed) =
                                    <Self::Reply as #raf::WireEncode>::FIXED_WIRE_SIZE
                                {
                                    if __fixed == 0usize {
                                        let __units =
                                            <Self::Reply as #raf::WireEncode>::ENCODE_ZST_WORK_UNITS;
                                        ctx.consume_zst_budget(
                                            if __units == 0usize { 1usize } else { __units },
                                        )?;
                                    }
                                    ctx.check_fixed_depth(
                                        <Self::Reply as #raf::WireEncode>::ENCODE_FIXED_WIRE_DEPTH,
                                    )?;
                                    ctx.check_additional_budget(dst, __fixed)?;
                                    #raf::internal::wire_buf::write_fixed_with(
                                        dst,
                                        __fixed,
                                        |__w| {
                                            <Self::Reply as #raf::WireEncode>::wire_encode_fixed(
                                                reply,
                                                __w,
                                            );
                                        },
                                    );
                                    ::core::result::Result::Ok(())
                                } else {
                                    if <Self::Reply as #raf::WireEncode>::MAY_DETACH_TAIL
                                        && ctx.can_detach_tail()
                                    {
                                        #raf::WireEncode::wire_encode_tail(reply, dst, ctx)?;
                                    } else {
                                        #raf::WireEncode::wire_encode(reply, dst, ctx)?;
                                    }
                                    ctx.check_frame_budget(dst)
                                }
                            },
                            quote! {
                                <Self::Reply as #raf::WireDecode>::wire_decode(src, ctx)
                            },
                        )
                    } else if is_wincode {
                        (
                            quote! { #raf::WincodeCodec::encode(reply, dst, ctx) },
                            quote! { #raf::WincodeCodec::decode(src, ctx) },
                        )
                    } else {
                        (
                            quote! { #raf::SerdeWincodeCodec::encode(reply, dst, ctx) },
                            quote! { #raf::SerdeWincodeCodec::decode(src, ctx) },
                        )
                    };

                    remote_request_impls.push(quote! {
                        impl #raf::RemoteRequestMessage<#enum_ident> for #req_ty {
                            #[inline]
                            fn encode_reply(
                                reply: &Self::Reply,
                                dst: &mut #raf::internal::BytesMut,
                                ctx: &mut #raf::EncodeCtx<'_>,
                            ) -> ::core::result::Result<(), #raf::ActorError> {
                                #encode_reply_body
                            }

                            #[inline]
                            fn decode_reply(
                                src: &mut &[u8],
                                ctx: &mut #raf::DecodeCtx<'_>,
                            ) -> ::core::result::Result<Self::Reply, #raf::ActorError> {
                                #decode_reply_body
                            }
                        }
                    });

                    reply_variant_id_consts.push(quote! {
                        const #vid_const_ident: u32 = (#vid_expr).as_u32();
                    });
                    remote_reply_encode_arms.push(quote! {
                        #vid_const_ident => {
                            let typed = reply.downcast_ref::<#reply_ty>().ok_or_else(|| {
                                #raf::ActorError::with_message(
                                    #raf::ErrorCode::ProtocolMismatch,
                                    "remote reply runtime type mismatch",
                                )
                            })?;
                            <#req_ty as #raf::RemoteRequestMessage<#enum_ident>>::encode_reply(typed, dst, ctx)
                        }
                    });

                    if is_raf_binary {
                        remote_reply_plan_arms.push(quote! {
                            #vid_const_ident => {
                                if let ::core::option::Option::Some(typed) =
                                    reply.downcast_ref::<#reply_ty>()
                                {
                                    #raf::WireEncode::wire_encode_plan(typed)
                                } else {
                                    #raf::internal::WireEncodePlan::default()
                                }
                            }
                        });
                        payload_plan_arms.push(quote! {
                            Self::#var_ident(__req) => #raf::WireEncode::wire_encode_plan(__req)
                        });
                        payload_encode_arms.push(quote! {
                            Self::#var_ident(__req) => {
                                if let ::core::option::Option::Some(__fixed) =
                                    <#req_ty as #raf::WireEncode>::FIXED_WIRE_SIZE
                                {
                                    if __fixed == 0usize {
                                        let __units =
                                            <#req_ty as #raf::WireEncode>::ENCODE_ZST_WORK_UNITS;
                                        ctx.consume_zst_budget(
                                            if __units == 0usize { 1usize } else { __units },
                                        )?;
                                    }
                                    ctx.check_fixed_depth(
                                        <#req_ty as #raf::WireEncode>::ENCODE_FIXED_WIRE_DEPTH,
                                    )?;
                                    ctx.check_additional_budget(dst, __fixed)?;
                                    #raf::internal::wire_buf::write_fixed_with(
                                        dst,
                                        __fixed,
                                        |__w| {
                                            <#req_ty as #raf::WireEncode>::wire_encode_fixed(
                                                __req,
                                                __w,
                                            );
                                        },
                                    );
                                } else {
                                    if <#req_ty as #raf::WireEncode>::MAY_DETACH_TAIL
                                        && ctx.can_detach_tail()
                                    {
                                        #raf::WireEncode::wire_encode_tail(__req, dst, ctx)?;
                                    } else {
                                        #raf::WireEncode::wire_encode(__req, dst, ctx)?;
                                    }
                                    ctx.check_frame_budget(dst)?;
                                }
                                ::core::result::Result::Ok(#vid_expr)
                            }
                        });
                        payload_decode_arms.push(quote! {
                            #vid_const_ident => {
                                if let ::core::option::Option::Some(__fixed) =
                                    <#req_ty as #raf::WireDecode>::DIRECT_VARIANT_SIZE
                                {
                                    if __fixed == 0usize {
                                        let __units =
                                            <#req_ty as #raf::WireDecode>::ZST_WORK_UNITS;
                                        ctx.consume_zst_budget(
                                            if __units == 0usize { 1usize } else { __units },
                                        )?;
                                    }
                                    ctx.check_fixed_depth(
                                        <#req_ty as #raf::WireDecode>::FIXED_WIRE_DEPTH,
                                    )?;
                                    let mut __r =
                                        #raf::internal::wire_buf::FixedBufReader::take(src, __fixed)?;
                                    let __req =
                                        <#req_ty as #raf::WireDecode>::wire_decode_fixed(&mut __r)?;
                                    ::core::result::Result::Ok(Self::#var_ident(__req))
                                } else {
                                    let __req = <#req_ty as #raf::WireDecode>::wire_decode(src, ctx)?;
                                    ::core::result::Result::Ok(Self::#var_ident(__req))
                                }
                            }
                        });
                    } else if is_wincode {
                        remote_reply_plan_arms.push(quote! {
                            #vid_const_ident => {
                                if let ::core::option::Option::Some(typed) =
                                    reply.downcast_ref::<#reply_ty>()
                                {
                                    #raf::WincodeCodec::encode_plan(typed)
                                } else {
                                    #raf::internal::WireEncodePlan::default()
                                }
                            }
                        });
                    }
                }
            }
            VariantKind::Broadcast { inner_ty } => {
                if derive_remote && is_raf_binary {
                    match inner_ty {
                        Some(ty) => {
                            payload_plan_arms.push(quote! {
                                Self::#var_ident(__msg) => #raf::WireEncode::wire_encode_plan(__msg)
                            });
                            payload_encode_arms.push(quote! {
                                Self::#var_ident(__msg) => {
                                    if let ::core::option::Option::Some(__fixed) =
                                        <#ty as #raf::WireEncode>::FIXED_WIRE_SIZE
                                    {
                                        if __fixed == 0usize {
                                            let __units =
                                                <#ty as #raf::WireEncode>::ENCODE_ZST_WORK_UNITS;
                                            ctx.consume_zst_budget(
                                                if __units == 0usize { 1usize } else { __units },
                                            )?;
                                        }
                                        ctx.check_fixed_depth(
                                            <#ty as #raf::WireEncode>::ENCODE_FIXED_WIRE_DEPTH,
                                        )?;
                                        ctx.check_additional_budget(dst, __fixed)?;
                                        #raf::internal::wire_buf::write_fixed_with(
                                            dst,
                                            __fixed,
                                            |__w| {
                                                <#ty as #raf::WireEncode>::wire_encode_fixed(
                                                    __msg,
                                                    __w,
                                                );
                                            },
                                        );
                                    } else {
                                        if <#ty as #raf::WireEncode>::MAY_DETACH_TAIL
                                            && ctx.can_detach_tail()
                                        {
                                            #raf::WireEncode::wire_encode_tail(__msg, dst, ctx)?;
                                        } else {
                                            #raf::WireEncode::wire_encode(__msg, dst, ctx)?;
                                        }
                                        ctx.check_frame_budget(dst)?;
                                    }
                                    ::core::result::Result::Ok(#vid_expr)
                                }
                            });
                            payload_decode_arms.push(quote! {
                                #vid_const_ident => {
                                    if let ::core::option::Option::Some(__fixed) =
                                        <#ty as #raf::WireDecode>::DIRECT_VARIANT_SIZE
                                    {
                                        if __fixed == 0usize {
                                            let __units =
                                                <#ty as #raf::WireDecode>::ZST_WORK_UNITS;
                                            ctx.consume_zst_budget(
                                                if __units == 0usize { 1usize } else { __units },
                                            )?;
                                        }
                                        ctx.check_fixed_depth(
                                            <#ty as #raf::WireDecode>::FIXED_WIRE_DEPTH,
                                        )?;
                                        let mut __r =
                                            #raf::internal::wire_buf::FixedBufReader::take(src, __fixed)?;
                                        let __msg =
                                            <#ty as #raf::WireDecode>::wire_decode_fixed(&mut __r)?;
                                        ::core::result::Result::Ok(Self::#var_ident(__msg))
                                    } else {
                                        let __msg = <#ty as #raf::WireDecode>::wire_decode(src, ctx)?;
                                        ::core::result::Result::Ok(Self::#var_ident(__msg))
                                    }
                                }
                            });
                        }
                        None => {
                            payload_plan_arms.push(quote! {
                                Self::#var_ident => #raf::internal::WireEncodePlan::new(
                                    ::core::option::Option::Some(0usize),
                                    ::core::option::Option::None,
                                )
                            });
                            payload_encode_arms.push(quote! {
                                Self::#var_ident => ::core::result::Result::Ok(#vid_expr)
                            });
                            payload_decode_arms.push(quote! {
                                #vid_const_ident => ::core::result::Result::Ok(Self::#var_ident)
                            });
                        }
                    }
                }
                if let Some(ty) = inner_ty {
                    message_trait_impls.push(quote! {
                        impl #raf::BroadcastPayload<#enum_ident> for #ty {
                            #[inline]
                            fn into_shared_protocol(self) -> ::std::sync::Arc<#enum_ident> {
                                ::std::sync::Arc::new(#enum_ident::#var_ident(self))
                            }
                        }
                    });
                    if variant.unique_one_way_struct {
                        message_trait_impls.push(quote! {
                            impl ::core::convert::From<#ty> for #enum_ident {
                                #[inline]
                                fn from(msg: #ty) -> Self {
                                    Self::#var_ident(msg)
                                }
                            }

                            impl #raf::OneWayMessage<#enum_ident> for #ty {
                                #[inline]
                                fn into_protocol(self) -> #enum_ident {
                                    #enum_ident::#var_ident(self)
                                }
                            }
                        });
                    }
                }
            }
            VariantKind::OneWay { fields } => {
                if derive_remote && is_raf_binary {
                    match fields {
                        OneWayFields::SingleTuple(ty) => {
                            payload_plan_arms.push(quote! {
                                Self::#var_ident(__msg) => #raf::WireEncode::wire_encode_plan(__msg)
                            });
                            payload_encode_arms.push(quote! {
                                Self::#var_ident(__msg) => {
                                    if let ::core::option::Option::Some(__fixed) =
                                        <#ty as #raf::WireEncode>::FIXED_WIRE_SIZE
                                    {
                                        if __fixed == 0usize {
                                            let __units =
                                                <#ty as #raf::WireEncode>::ENCODE_ZST_WORK_UNITS;
                                            ctx.consume_zst_budget(
                                                if __units == 0usize { 1usize } else { __units },
                                            )?;
                                        }
                                        ctx.check_fixed_depth(
                                            <#ty as #raf::WireEncode>::ENCODE_FIXED_WIRE_DEPTH,
                                        )?;
                                        ctx.check_additional_budget(dst, __fixed)?;
                                        #raf::internal::wire_buf::write_fixed_with(
                                            dst,
                                            __fixed,
                                            |__w| {
                                                <#ty as #raf::WireEncode>::wire_encode_fixed(
                                                    __msg,
                                                    __w,
                                                );
                                            },
                                        );
                                    } else {
                                        if <#ty as #raf::WireEncode>::MAY_DETACH_TAIL
                                            && ctx.can_detach_tail()
                                        {
                                            #raf::WireEncode::wire_encode_tail(__msg, dst, ctx)?;
                                        } else {
                                            #raf::WireEncode::wire_encode(__msg, dst, ctx)?;
                                        }
                                        ctx.check_frame_budget(dst)?;
                                    }
                                    ::core::result::Result::Ok(#vid_expr)
                                }
                            });
                            payload_decode_arms.push(quote! {
                                #vid_const_ident => {
                                    if let ::core::option::Option::Some(__fixed) =
                                        <#ty as #raf::WireDecode>::DIRECT_VARIANT_SIZE
                                    {
                                        if __fixed == 0usize {
                                            let __units =
                                                <#ty as #raf::WireDecode>::ZST_WORK_UNITS;
                                            ctx.consume_zst_budget(
                                                if __units == 0usize { 1usize } else { __units },
                                            )?;
                                        }
                                        ctx.check_fixed_depth(
                                            <#ty as #raf::WireDecode>::FIXED_WIRE_DEPTH,
                                        )?;
                                        let mut __r =
                                            #raf::internal::wire_buf::FixedBufReader::take(src, __fixed)?;
                                        let __msg =
                                            <#ty as #raf::WireDecode>::wire_decode_fixed(&mut __r)?;
                                        ::core::result::Result::Ok(Self::#var_ident(__msg))
                                    } else {
                                        let __msg = <#ty as #raf::WireDecode>::wire_decode(src, ctx)?;
                                        ::core::result::Result::Ok(Self::#var_ident(__msg))
                                    }
                                }
                            });
                        }
                        OneWayFields::MultiTuple(tys) if !tys.is_empty() => {
                            let n_fields = tys.len();
                            let mut binds = Vec::with_capacity(n_fields);
                            let mut hints = Vec::with_capacity(n_fields);
                            let mut encs = Vec::with_capacity(n_fields);
                            let mut enc_fixed = Vec::with_capacity(n_fields);
                            let mut decs = Vec::with_capacity(n_fields);
                            let mut dec_fixed = Vec::with_capacity(n_fields);
                            let mut enc_fixed_acc = Vec::with_capacity(n_fields);
                            let mut dec_fixed_acc = Vec::with_capacity(n_fields);
                            let mut enc_depth_acc = Vec::with_capacity(n_fields);
                            let mut dec_depth_acc = Vec::with_capacity(n_fields);
                            let mut plan_align_steps = Vec::with_capacity(n_fields);
                            for (fi, ty) in tys.iter().enumerate() {
                                let b = format_ident!("__f_{fi}");
                                let is_last = fi + 1 == n_fields;
                                binds.push(b.clone());
                                hints.push(quote! { #raf::WireEncode::wire_size_hint(#b) });
                                if is_last {
                                    encs.push(quote! {
                                        if <#ty as #raf::WireEncode>::MAY_DETACH_TAIL
                                            && ctx.can_detach_tail()
                                        {
                                            #raf::WireEncode::wire_encode_tail(#b, dst, ctx)?;
                                        } else {
                                            #raf::WireEncode::wire_encode(#b, dst, ctx)?;
                                        }
                                    });
                                } else {
                                    encs.push(
                                        quote! { #raf::WireEncode::wire_encode(#b, dst, ctx)?; },
                                    );
                                }
                                enc_fixed.push(quote! {
                                    <#ty as #raf::WireEncode>::wire_encode_fixed(#b, __w);
                                });
                                decs.push(quote! {
                                    let #b = <#ty as #raf::WireDecode>::wire_decode(src, ctx)?;
                                });
                                dec_fixed.push(quote! {
                                    let #b = <#ty as #raf::WireDecode>::wire_decode_fixed(&mut __r)?;
                                });
                                enc_fixed_acc.push(quote! {
                                    __acc = #raf::internal::wire_buf::sum_fixed_size(
                                        __acc,
                                        <#ty as #raf::WireEncode>::FIXED_WIRE_SIZE,
                                    );
                                });
                                dec_fixed_acc.push(quote! {
                                    __acc = #raf::internal::wire_buf::sum_fixed_size(
                                        __acc,
                                        <#ty as #raf::WireDecode>::FIXED_WIRE_SIZE,
                                    );
                                });
                                enc_depth_acc.push(quote! {
                                    __d = #raf::internal::wire_buf::max_depth(
                                        __d,
                                        <#ty as #raf::WireEncode>::ENCODE_FIXED_WIRE_DEPTH,
                                    );
                                });
                                dec_depth_acc.push(quote! {
                                    __d = #raf::internal::wire_buf::max_depth(
                                        __d,
                                        <#ty as #raf::WireDecode>::FIXED_WIRE_DEPTH,
                                    );
                                });
                                plan_align_steps.push(quote! {
                                    if __align.is_none()
                                        && let ::core::option::Option::Some(__off) = __prefix
                                        && <#ty as #raf::WireEncode>::MAY_HAVE_BULK_ALIGN
                                        && let ::core::option::Option::Some((__rel, __m)) =
                                            #raf::WireEncode::wire_bulk_align_hint(#b)
                                    {
                                        __align = ::core::option::Option::Some((
                                            __off.saturating_add(__rel),
                                            __m,
                                        ));
                                    }
                                });
                                if !is_last {
                                    plan_align_steps.push(quote! {
                                        __prefix = #raf::internal::wire_buf::sum_fixed_size(
                                            __prefix,
                                            <#ty as #raf::WireEncode>::FIXED_WIRE_SIZE,
                                        );
                                    });
                                }
                            }
                            let last_bind = binds.last().expect("MultiTuple non-empty");
                            let last_ty = tys.last().expect("MultiTuple non-empty");
                            payload_plan_arms.push(quote! {
                                Self::#var_ident(#(#binds),*) => {
                                    let __detached = if <#last_ty as #raf::WireEncode>::MAY_DETACH_TAIL {
                                        #raf::WireEncode::wire_detached_tail_len(#last_bind)
                                    } else {
                                        0usize
                                    };
                                    let __hint = (0usize #(.saturating_add(#hints))*)
                                        .saturating_sub(__detached);
                                    let mut __align: ::core::option::Option<(usize, u8)> =
                                        ::core::option::Option::None;
                                    if __detached == 0usize {
                                        #[allow(unused_mut)]
                                        let mut __prefix: ::core::option::Option<usize> =
                                            ::core::option::Option::Some(0usize);
                                        #(#plan_align_steps)*
                                        let _ = __prefix;
                                    }
                                    #raf::internal::WireEncodePlan::new(
                                        ::core::option::Option::Some(__hint),
                                        __align,
                                    )
                                    .with_detached_tail(__detached)
                                }
                            });
                            payload_encode_arms.push(quote! {
                                Self::#var_ident(#(#binds),*) => {
                                    let __fixed_opt: ::core::option::Option<usize> = {
                                        let mut __acc = ::core::option::Option::Some(0usize);
                                        #(#enc_fixed_acc)*
                                        __acc
                                    };
                                    if let ::core::option::Option::Some(__fixed) = __fixed_opt
                                        && __fixed > 0usize
                                    {
                                        let __depth: u8 = {
                                            let mut __d = 0u8;
                                            #(#enc_depth_acc)*
                                            __d
                                        };
                                        ctx.check_fixed_depth(__depth)?;
                                        ctx.check_additional_budget(dst, __fixed)?;
                                        #raf::internal::wire_buf::write_fixed_with(
                                            dst,
                                            __fixed,
                                            |__w| {
                                                #(#enc_fixed)*
                                            },
                                        );
                                    } else {
                                        ctx.reserve_unplanned(dst, || 0usize #(.saturating_add(#hints))*);
                                        #(#encs)*
                                        ctx.check_frame_budget(dst)?;
                                    }
                                    ::core::result::Result::Ok(#vid_expr)
                                }
                            });
                            payload_decode_arms.push(quote! {
                                #vid_const_ident => {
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
                                            #(#dec_depth_acc)*
                                            __d
                                        };
                                        ctx.check_fixed_depth(__depth)?;
                                        let mut __r = #raf::internal::wire_buf::FixedBufReader::take(
                                            src,
                                            __fixed,
                                        )?;
                                        #(#dec_fixed)*
                                        ::core::result::Result::Ok(Self::#var_ident(#(#binds),*))
                                    } else {
                                        #(#decs)*
                                        ::core::result::Result::Ok(Self::#var_ident(#(#binds),*))
                                    }
                                }
                            });
                        }
                        OneWayFields::Named(named_fields) if !named_fields.is_empty() => {
                            let n_fields = named_fields.len();
                            let mut pat_fields = Vec::with_capacity(n_fields);
                            let mut init_fields = Vec::with_capacity(n_fields);
                            let mut hints = Vec::with_capacity(n_fields);
                            let mut encs = Vec::with_capacity(n_fields);
                            let mut enc_fixed = Vec::with_capacity(n_fields);
                            let mut decs = Vec::with_capacity(n_fields);
                            let mut dec_fixed = Vec::with_capacity(n_fields);
                            let mut enc_fixed_acc = Vec::with_capacity(n_fields);
                            let mut dec_fixed_acc = Vec::with_capacity(n_fields);
                            let mut enc_depth_acc = Vec::with_capacity(n_fields);
                            let mut dec_depth_acc = Vec::with_capacity(n_fields);
                            let mut plan_align_steps = Vec::with_capacity(n_fields);
                            let mut last_bind_opt: Option<syn::Ident> = None;
                            for (fi, (fname, ty)) in named_fields.iter().enumerate() {
                                let bind = format_ident!("__raf_f_{fi}");
                                let is_last = fi + 1 == n_fields;
                                if is_last {
                                    last_bind_opt = Some(bind.clone());
                                }
                                pat_fields.push(quote! { #fname: #bind });
                                init_fields.push(quote! { #fname: #bind });
                                hints.push(quote! { #raf::WireEncode::wire_size_hint(#bind) });
                                if is_last {
                                    encs.push(quote! {
                                        if <#ty as #raf::WireEncode>::MAY_DETACH_TAIL
                                            && ctx.can_detach_tail()
                                        {
                                            #raf::WireEncode::wire_encode_tail(#bind, dst, ctx)?;
                                        } else {
                                            #raf::WireEncode::wire_encode(#bind, dst, ctx)?;
                                        }
                                    });
                                } else {
                                    encs.push(quote! {
                                        #raf::WireEncode::wire_encode(#bind, dst, ctx)?;
                                    });
                                }
                                enc_fixed.push(quote! {
                                    <#ty as #raf::WireEncode>::wire_encode_fixed(#bind, __w);
                                });
                                decs.push(quote! {
                                    let #bind = <#ty as #raf::WireDecode>::wire_decode(src, ctx)?;
                                });
                                dec_fixed.push(quote! {
                                    let #bind = <#ty as #raf::WireDecode>::wire_decode_fixed(&mut __r)?;
                                });
                                enc_fixed_acc.push(quote! {
                                    __acc = #raf::internal::wire_buf::sum_fixed_size(
                                        __acc,
                                        <#ty as #raf::WireEncode>::FIXED_WIRE_SIZE,
                                    );
                                });
                                dec_fixed_acc.push(quote! {
                                    __acc = #raf::internal::wire_buf::sum_fixed_size(
                                        __acc,
                                        <#ty as #raf::WireDecode>::FIXED_WIRE_SIZE,
                                    );
                                });
                                enc_depth_acc.push(quote! {
                                    __d = #raf::internal::wire_buf::max_depth(
                                        __d,
                                        <#ty as #raf::WireEncode>::ENCODE_FIXED_WIRE_DEPTH,
                                    );
                                });
                                dec_depth_acc.push(quote! {
                                    __d = #raf::internal::wire_buf::max_depth(
                                        __d,
                                        <#ty as #raf::WireDecode>::FIXED_WIRE_DEPTH,
                                    );
                                });
                                plan_align_steps.push(quote! {
                                    if __align.is_none()
                                        && let ::core::option::Option::Some(__off) = __prefix
                                        && <#ty as #raf::WireEncode>::MAY_HAVE_BULK_ALIGN
                                        && let ::core::option::Option::Some((__rel, __m)) =
                                            #raf::WireEncode::wire_bulk_align_hint(#bind)
                                    {
                                        __align = ::core::option::Option::Some((
                                            __off.saturating_add(__rel),
                                            __m,
                                        ));
                                    }
                                });
                                if !is_last {
                                    plan_align_steps.push(quote! {
                                        __prefix = #raf::internal::wire_buf::sum_fixed_size(
                                            __prefix,
                                            <#ty as #raf::WireEncode>::FIXED_WIRE_SIZE,
                                        );
                                    });
                                }
                            }
                            let named_detach_expr = if let Some(ref lb) = last_bind_opt {
                                let last_ty = &named_fields.last().expect("Named non-empty").1;
                                quote! {
                                    if <#last_ty as #raf::WireEncode>::MAY_DETACH_TAIL {
                                        #raf::WireEncode::wire_detached_tail_len(#lb)
                                    } else {
                                        0usize
                                    }
                                }
                            } else {
                                quote! { 0usize }
                            };
                            payload_plan_arms.push(quote! {
                                Self::#var_ident { #(#pat_fields),* } => {
                                    let __detached = #named_detach_expr;
                                    let __hint = (0usize #(.saturating_add(#hints))*)
                                        .saturating_sub(__detached);
                                    let mut __align: ::core::option::Option<(usize, u8)> =
                                        ::core::option::Option::None;
                                    if __detached == 0usize {
                                        #[allow(unused_mut)]
                                        let mut __prefix: ::core::option::Option<usize> =
                                            ::core::option::Option::Some(0usize);
                                        #(#plan_align_steps)*
                                        let _ = __prefix;
                                    }
                                    #raf::internal::WireEncodePlan::new(
                                        ::core::option::Option::Some(__hint),
                                        __align,
                                    )
                                    .with_detached_tail(__detached)
                                }
                            });
                            payload_encode_arms.push(quote! {
                                Self::#var_ident { #(#pat_fields),* } => {
                                    let __fixed_opt: ::core::option::Option<usize> = {
                                        let mut __acc = ::core::option::Option::Some(0usize);
                                        #(#enc_fixed_acc)*
                                        __acc
                                    };
                                    if let ::core::option::Option::Some(__fixed) = __fixed_opt
                                        && __fixed > 0usize
                                    {
                                        let __depth: u8 = {
                                            let mut __d = 0u8;
                                            #(#enc_depth_acc)*
                                            __d
                                        };
                                        ctx.check_fixed_depth(__depth)?;
                                        ctx.check_additional_budget(dst, __fixed)?;
                                        #raf::internal::wire_buf::write_fixed_with(
                                            dst,
                                            __fixed,
                                            |__w| {
                                                #(#enc_fixed)*
                                            },
                                        );
                                    } else {
                                        ctx.reserve_unplanned(dst, || 0usize #(.saturating_add(#hints))*);
                                        #(#encs)*
                                        ctx.check_frame_budget(dst)?;
                                    }
                                    ::core::result::Result::Ok(#vid_expr)
                                }
                            });
                            payload_decode_arms.push(quote! {
                                #vid_const_ident => {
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
                                            #(#dec_depth_acc)*
                                            __d
                                        };
                                        ctx.check_fixed_depth(__depth)?;
                                        let mut __r = #raf::internal::wire_buf::FixedBufReader::take(
                                            src,
                                            __fixed,
                                        )?;
                                        #(#dec_fixed)*
                                        ::core::result::Result::Ok(Self::#var_ident { #(#init_fields),* })
                                    } else {
                                        #(#decs)*
                                        ::core::result::Result::Ok(Self::#var_ident { #(#init_fields),* })
                                    }
                                }
                            });
                        }
                        empty => {
                            let value = match empty {
                                OneWayFields::MultiTuple(_) => quote! { Self::#var_ident() },
                                OneWayFields::Named(_) => quote! { Self::#var_ident {} },
                                _ => quote! { Self::#var_ident },
                            };
                            payload_plan_arms.push(quote! {
                                #value => #raf::internal::WireEncodePlan::new(
                                    ::core::option::Option::Some(0usize),
                                    ::core::option::Option::None,
                                )
                            });
                            payload_encode_arms.push(quote! {
                                #value => ::core::result::Result::Ok(#vid_expr)
                            });
                            payload_decode_arms.push(quote! {
                                #vid_const_ident => ::core::result::Result::Ok(#value)
                            });
                        }
                    }
                }
                if let OneWayFields::SingleTuple(ty) = fields
                    && variant.unique_one_way_struct
                {
                    message_trait_impls.push(quote! {
                        impl ::core::convert::From<#ty> for #enum_ident {
                            #[inline]
                            fn from(msg: #ty) -> Self {
                                Self::#var_ident(msg)
                            }
                        }

                        impl #raf::OneWayMessage<#enum_ident> for #ty {
                            #[inline]
                            fn into_protocol(self) -> #enum_ident {
                                #enum_ident::#var_ident(self)
                            }
                        }
                    });
                }
            }
        }
    }

    // Compile-time VariantId collision check (catches collisions even when wire_name
    // is derived from `module_path!()`).
    let collision_check = quote! {
        const _: () = {
            const IDS: &[u32] = &[#(#variant_id_u32_exprs),*];
            let mut i = 0usize;
            while i < IDS.len() {
                let mut j = i + 1;
                while j < IDS.len() {
                    ::core::assert!(
                        IDS[i] != IDS[j],
                        "VariantId collision detected within #[derive(Protocol)] enum; assign explicit #[variant(id = N)]"
                    );
                    j += 1;
                }
                i += 1;
            }
        };
    };

    // Optional compile-time max_inline_size static assertion
    let max_size_check = spec.max_inline_size.map(|limit| {
        quote! {
            const _: () = ::core::assert!(
                ::core::mem::size_of::<#enum_ident>() <= #limit,
                "Protocol enum size exceeds #[protocol(max_inline_size = ...)]; consider boxing large variants"
            );
        }
    });

    // Empty-enum safe match handling
    let variant_id_body = if variant_id_match_arms.is_empty() {
        quote! { match *self {} }
    } else {
        quote! { match self { #(#variant_id_match_arms,)* } }
    };
    let variant_name_body = if variant_name_match_arms.is_empty() {
        quote! { match *self {} }
    } else {
        quote! { match self { #(#variant_name_match_arms,)* } }
    };
    let is_broadcast_body = if is_broadcast_match_arms.is_empty() {
        quote! { false }
    } else {
        quote! { match self { #(#is_broadcast_match_arms,)* } }
    };
    let is_request_body = if is_request_match_arms.is_empty() {
        quote! { ::core::option::Option::Some(false) }
    } else {
        quote! { match self { #(#is_request_match_arms,)* } }
    };

    let blocking_ident = blocking_enum_ident(spec);
    let into_blocking_body = generate_into_blocking_body(spec);

    let protocol_remote_encode_method = if has_remote_bridge {
        quote! {
            #[inline]
            fn encode_remote_variant(
                &self,
                dst: &mut #raf::internal::BytesMut,
                ctx: &mut #raf::EncodeCtx<'_>,
            ) -> ::core::result::Result<#raf::VariantId, #raf::ActorError> {
                <Self as #raf::RemoteProtocol>::encode_variant(self, dst, ctx)
            }

            #[inline]
            fn remote_wire_encode_plan(&self) -> #raf::internal::WireEncodePlan {
                <Self as #raf::RemoteProtocol>::encode_plan(self)
            }
        }
    } else {
        TokenStream::new()
    };

    let remote_protocol_plan_methods = if derive_remote && (is_raf_binary || is_wincode) {
        let encode_plan_body = if payload_plan_arms.is_empty() {
            quote! { match *msg {} }
        } else {
            quote! {
                match msg {
                    #(#payload_plan_arms,)*
                }
            }
        };
        let reply_plan_method = if remote_reply_plan_arms.is_empty() {
            TokenStream::new()
        } else {
            quote! {
                #[inline]
                fn reply_plan_for_variant(
                    variant_id: #raf::VariantId,
                    reply: &dyn ::core::any::Any,
                ) -> #raf::internal::WireEncodePlan {
                    #(#reply_variant_id_consts)*
                    match variant_id.as_u32() {
                        #(#remote_reply_plan_arms,)*
                        _ => #raf::internal::WireEncodePlan::default(),
                    }
                }
            }
        };
        quote! {
            #[inline]
            fn encode_plan(msg: &Self) -> #raf::internal::WireEncodePlan {
                #encode_plan_body
            }

            #reply_plan_method
        }
    } else {
        TokenStream::new()
    };

    let remote_protocol_impl = if derive_remote {
        let (encode_variant_body, decode_variant_body) = if is_raf_binary || is_wincode {
            let enc_body = if payload_encode_arms.is_empty() {
                quote! { match *msg {} }
            } else {
                quote! {
                    match msg {
                        #(#payload_encode_arms,)*
                    }
                }
            };
            (
                enc_body,
                quote! {
                    #(#variant_id_consts)*
                    match variant_id.as_u32() {
                        #(#payload_decode_arms,)*
                        _ => ::core::result::Result::Err(#raf::ActorError::with_message(
                            #raf::ErrorCode::ProtocolMismatch,
                            "unknown wire variant id or invalid unit payload",
                        )),
                    }
                },
            )
        } else {
            (
                quote! {
                    #raf::SerdeWincodeCodec::encode(msg, dst, ctx)?;
                    ::core::result::Result::Ok(msg.variant_id())
                },
                quote! {
                    let decoded: Self = #raf::SerdeWincodeCodec::decode(src, ctx)?;
                    if decoded.variant_id() != variant_id {
                        return ::core::result::Result::Err(#raf::ActorError::with_message(
                            #raf::ErrorCode::ProtocolMismatch,
                            "decoded wire variant id does not match frame header variant id",
                        ));
                    }
                    ::core::result::Result::Ok(decoded)
                },
            )
        };

        quote! {
            impl #raf::RemoteProtocol for #enum_ident {
                #[inline]
                fn encode_variant(
                    msg: &Self,
                    dst: &mut #raf::internal::BytesMut,
                    ctx: &mut #raf::EncodeCtx<'_>,
                ) -> ::core::result::Result<#raf::VariantId, #raf::ActorError> {
                    #encode_variant_body
                }

                #[inline]
                fn decode_variant(
                    variant_id: #raf::VariantId,
                    src: &mut &[u8],
                    ctx: &mut #raf::DecodeCtx<'_>,
                ) -> ::core::result::Result<Self, #raf::ActorError> {
                    #decode_variant_body
                }

                fn encode_reply_for_variant(
                    variant_id: #raf::VariantId,
                    reply: &dyn ::core::any::Any,
                    dst: &mut #raf::internal::BytesMut,
                    ctx: &mut #raf::EncodeCtx<'_>,
                ) -> ::core::result::Result<(), #raf::ActorError> {
                    #(#reply_variant_id_consts)*
                    match variant_id.as_u32() {
                        #(#remote_reply_encode_arms,)*
                        _ => ::core::result::Result::Err(#raf::ActorError::with_message(
                            #raf::ErrorCode::ProtocolMismatch,
                            "unknown remote request variant id for reply encoding",
                        )),
                    }
                }

                #remote_protocol_plan_methods
            }

            #(#remote_request_impls)*
        }
    } else {
        TokenStream::new()
    };

    quote! {
        #collision_check
        #max_size_check

        impl #enum_ident {
            /// Returns the deterministic compile-time `VariantId` of this enum value.
            #[inline]
            pub const fn variant_id(&self) -> #raf::VariantId {
                #variant_id_body
            }

            /// Returns the static variant name (used for structured dead-letter tracing).
            #[inline]
            pub const fn variant_name(&self) -> &'static str {
                #variant_name_body
            }
        }

        impl #raf::Protocol for #enum_ident {
            const WIRE_NAME: &'static str = #wire_name_expr;
            const PROTOCOL_ID: #raf::ProtocolId = #protocol_id_expr;
            const PROTOCOL_VERSION: #raf::ProtocolVersion = #raf::ProtocolVersion::new(#version);
            const MIN_COMPATIBLE_VERSION: #raf::ProtocolVersion =
                #raf::ProtocolVersion::new(#min_compatible_version);
            const CODEC_ID: #raf::CodecId = #codec_id_expr;
            const MAILBOX_POLICY: #raf::MailboxPolicy = #mailbox_policy_expr;

            type BlockingMessage = #blocking_ident;

            #[inline]
            fn into_blocking_message(
                payload: #raf::Payload<Self>,
                reply_route: ::core::option::Option<#raf::internal::RawReplyRoute>,
            ) -> Self::BlockingMessage {
                let _ = &reply_route;
                #into_blocking_body
            }

            #[inline]
            fn is_broadcast_variant(&self) -> bool {
                #is_broadcast_body
            }

            #[inline]
            fn is_request_variant(&self) -> ::core::option::Option<bool> {
                #is_request_body
            }

            #protocol_remote_encode_method
        }

        impl #raf::OneWayMessage<#enum_ident> for #enum_ident {
            #[inline]
            fn into_protocol(self) -> #enum_ident {
                self
            }
        }

        #(#message_trait_impls)*
        #remote_protocol_impl
    }
}
