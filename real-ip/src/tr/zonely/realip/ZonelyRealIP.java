package tr.zonely.realip;

import io.netty.channel.*;
import java.lang.reflect.Field;
import java.net.*;
import java.util.*;
import org.bukkit.plugin.java.JavaPlugin;

public final class ZonelyRealIP extends JavaPlugin {
    private final List<Channel> listeners = new ArrayList<>();
    private static final String NAME = "zonely-real-ip";

    @Override public void onEnable() {
        saveDefaultConfig();
        try {
            Set<InetAddress> peers = new HashSet<>();
            for (String s : getConfig().getStringList("trusted-proxies")) peers.add(Header.literal(s.trim()));
            if (peers.isEmpty()) throw new IllegalArgumentException("Set trusted-proxies in config.yml");
            Object server = getServer().getClass().getMethod("getServer").invoke(getServer());
            Object network = server.getClass().getMethod("getServerConnection").invoke(server);
            for (Field f : network.getClass().getDeclaredFields()) {
                if (!List.class.isAssignableFrom(f.getType())) continue;
                f.setAccessible(true);
                List<?> entries = (List<?>) f.get(network);
                if (entries == null) continue;
                synchronized (entries) {
                    for (Object entry : entries) {
                        if (!(entry instanceof ChannelFuture)) continue;
                        Channel listener = ((ChannelFuture) entry).channel();
                        if (!(listener.localAddress() instanceof InetSocketAddress) || listeners.contains(listener)) continue;
                        listener.pipeline().addFirst(NAME, new Gate(peers));
                        listeners.add(listener);
                    }
                }
            }
            if (listeners.isEmpty()) throw new IllegalStateException("No compatible Spigot listener found");
            getLogger().info("PROXY v1 enabled on " + listeners.size() + " listener(s).");
        } catch (Exception e) {
            getLogger().severe("Real IP unavailable. Keep the game port restricted. " + e.getMessage());
            getServer().getPluginManager().disablePlugin(this);
        }
    }

    @Override public void onDisable() {
        for (Channel listener : listeners)
            if (listener.pipeline().get(NAME) != null) listener.pipeline().remove(NAME);
        listeners.clear();
    }

    static final class Gate extends ChannelInboundHandlerAdapter {
        private final Set<InetAddress> peers;
        Gate(Set<InetAddress> peers) { this.peers = peers; }
        @Override public void channelRead(ChannelHandlerContext ctx, Object message) {
            if (message instanceof Channel) {
                Channel child = (Channel)message;
                if (!(child.remoteAddress() instanceof InetSocketAddress) ||
                    !peers.contains(((InetSocketAddress) child.remoteAddress()).getAddress())) {
                    child.unsafe().closeForcibly();
                    return;
                }
                child.pipeline().addFirst(NAME, new Header());
            }
            ctx.fireChannelRead(message);
        }
    }
}
