package tr.zonely.realip;

import io.netty.buffer.ByteBuf;
import io.netty.channel.ChannelHandlerContext;
import io.netty.handler.codec.ByteToMessageDecoder;
import io.netty.util.NetUtil;
import java.lang.reflect.Field;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.List;

final class Header extends ByteToMessageDecoder {
    static InetAddress literal(String ip) throws Exception {
        if (ip.isEmpty() || ip.indexOf('%') >= 0 ||
            !(NetUtil.isValidIpV4Address(ip) || NetUtil.isValidIpV6Address(ip)))
            throw new IllegalArgumentException("Expected an IP literal");
        return InetAddress.getByAddress(NetUtil.createByteArrayFromIpAddressString(ip));
    }

    private static int port(String text) {
        if (!text.matches("[1-9][0-9]{0,4}")) throw new IllegalArgumentException();
        int n = Integer.parseInt(text);
        if (n > 65535) throw new IllegalArgumentException();
        return n;
    }

    static InetSocketAddress parse(String header) throws Exception {
        String[] args=header.split(" ",-1);
        if (args.length!=6 || !args[0].equals("PROXY")) throw new IllegalArgumentException();
        InetAddress client=literal(args[2]), target=literal(args[3]);
        if (!args[1].equals(client instanceof Inet4Address ? "TCP4":"TCP6") ||
            client.getClass()!=target.getClass() || client.isAnyLocalAddress() || client.isMulticastAddress())
            throw new IllegalArgumentException();
        port(args[5]);
        return new InetSocketAddress(client,port(args[4]));
    }

    static void apply(Object manager, InetSocketAddress address) throws Exception {
        if (manager==null) throw new IllegalStateException();
        Field found=null;
        for (Field f:manager.getClass().getFields()) {
            if (f.getType()!=SocketAddress.class || java.lang.reflect.Modifier.isStatic(f.getModifiers())) continue;
            if (found!=null) throw new IllegalStateException();
            found=f;
        }
        if (found==null) throw new IllegalStateException();
        found.set(manager,address);
    }

    @Override protected void decode(ChannelHandlerContext ctx,ByteBuf in,List<Object> out) {
        int start=in.readerIndex();
        try {
            for (int i=0;i<Math.min(108,in.readableBytes());i++) {
                if (in.getByte(start+i)!=10) continue;
                if (i==0 || in.getByte(start+i-1)!=13) throw new IllegalArgumentException();
                InetSocketAddress address=parse(in.toString(start,i-1,StandardCharsets.US_ASCII));
                apply(ctx.pipeline().get("packet_handler"),address);
                in.skipBytes(i+1);
                ctx.pipeline().remove(this);
                return;
            }
            if (in.readableBytes()>=108) throw new IllegalArgumentException();
        } catch (Exception ex) {
            in.skipBytes(in.readableBytes());
            ctx.close();
        }
    }
}
