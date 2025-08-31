const express = require('express');
const http = require('http');
const socketIo = require('socket.io');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const mongoose = require('mongoose');

const app = express();
const server = http.createServer(app);
const io = socketIo(server, {
    cors: {
        origin: "*",
        methods: ["GET", "POST"]
    }
});

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'your-secret-key-change-in-production';
const MONGODB_URI = process.env.MONGODB_URI || 'mongodb+srv://pranayprateek106_db_user:WPyyAHHO3YJaLLJ7@cluster0.2oxfv4e.mongodb.net/chatapp?retryWrites=true&w=majority';

app.use(cors());
app.use(express.json());

mongoose.connect(MONGODB_URI, {
    useNewUrlParser: true,
    useUnifiedTopology: true
}).then(() => {
    console.log('Connected to MongoDB');
}).catch(err => {
    console.error('MongoDB connection error:', err);
});

const userSchema = new mongoose.Schema({
    name: { type: String, required: true },
    email: { type: String, required: true, unique: true },
    password: { type: String, required: true },
    online: { type: Boolean, default: false }
}, { timestamps: true });

const messageSchema = new mongoose.Schema({
    sender: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    recipient: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    content: { type: String, required: true }
}, { timestamps: true });

const User = mongoose.model('User', userSchema);
const Message = mongoose.model('Message', messageSchema);

const authenticateToken = async (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];

    if (!token) {
        return res.status(401).json({ message: 'Access token required' });
    }

    try {
        const decoded = jwt.verify(token, JWT_SECRET);
        const user = await User.findById(decoded.userId);
        if (!user) {
            return res.status(401).json({ message: 'User not found' });
        }
        req.user = user;
        next();
    } catch (error) {
        return res.status(403).json({ message: 'Invalid or expired token' });
    }
};

app.post('/auth/register', async (req, res) => {
    try {
        const { name, email, password } = req.body;

        if (!name || !email || !password) {
            return res.status(400).json({ message: 'All fields are required' });
        }

        const existingUser = await User.findOne({ email });
        if (existingUser) {
            return res.status(400).json({ message: 'User already exists with this email' });
        }

        const hashedPassword = await bcrypt.hash(password, 12);

        const user = new User({
            name,
            email,
            password: hashedPassword
        });

        await user.save();

        res.status(201).json({ 
            message: 'User created successfully',
            user: { _id: user._id, name: user.name, email: user.email }
        });
    } catch (error) {
        console.error('Registration error:', error);
        res.status(500).json({ message: 'Internal server error' });
    }
});

app.post('/auth/login', async (req, res) => {
    try {
        const { email, password } = req.body;

        if (!email || !password) {
            return res.status(400).json({ message: 'Email and password are required' });
        }

        const user = await User.findOne({ email });
        if (!user) {
            return res.status(400).json({ message: 'Invalid credentials' });
        }

        const isValidPassword = await bcrypt.compare(password, user.password);
        if (!isValidPassword) {
            return res.status(400).json({ message: 'Invalid credentials' });
        }

        const token = jwt.sign({ userId: user._id }, JWT_SECRET, { expiresIn: '7d' });

        await User.findByIdAndUpdate(user._id, { online: true });

        res.json({
            token,
            user: { _id: user._id, name: user.name, email: user.email }
        });
    } catch (error) {
        console.error('Login error:', error);
        res.status(500).json({ message: 'Internal server error' });
    }
});

app.get('/auth/me', authenticateToken, async (req, res) => {
    res.json({ user: { _id: req.user._id, name: req.user.name, email: req.user.email } });
});

app.get('/messages/:userId', authenticateToken, async (req, res) => {
    try {
        const { userId } = req.params;
        const currentUserId = req.user._id;

        const messages = await Message.find({
            $or: [
                { sender: currentUserId, recipient: userId },
                { sender: userId, recipient: currentUserId }
            ]
        }).populate('sender', 'name email').populate('recipient', 'name email').sort({ createdAt: 1 });

        res.json(messages);
    } catch (error) {
        console.error('Get messages error:', error);
        res.status(500).json({ message: 'Internal server error' });
    }
});

const socketAuth = async (socket, next) => {
    try {
        const token = socket.handshake.auth.token;
        if (!token) {
            return next(new Error('Authentication error'));
        }

        const decoded = jwt.verify(token, JWT_SECRET);
        const user = await User.findById(decoded.userId);
        if (!user) {
            return next(new Error('User not found'));
        }

        socket.user = user;
        next();
    } catch (error) {
        next(new Error('Authentication error'));
    }
};

io.use(socketAuth);

const connectedUsers = new Map();

io.on('connection', async (socket) => {
    console.log(`User ${socket.user.name} connected`);
    
    connectedUsers.set(socket.user._id.toString(), socket);
    await User.findByIdAndUpdate(socket.user._id, { online: true });

    const users = await User.find({}, 'name email online');
    io.emit('users', users);

    socket.on('message', async (data) => {
        try {
            const { recipient, content } = data;
            
            console.log(`Message from ${socket.user.name} to ${recipient}: ${content}`);
            
            if (!recipient || !content) {
                return;
            }

            const message = new Message({
                sender: socket.user._id,
                recipient: recipient,
                content: content
            });

            await message.save();
            await message.populate('sender', 'name email');
            await message.populate('recipient', 'name email');

            console.log('Message saved and populated:', message);

            // Send to sender
            socket.emit('message', message);

            // Send to recipient if online
            const recipientSocket = connectedUsers.get(recipient);
            if (recipientSocket) {
                console.log('Sending to recipient socket');
                recipientSocket.emit('message', message);
            } else {
                console.log('Recipient not online');
            }

        } catch (error) {
            console.error('Message error:', error);
        }
    });

    socket.on('disconnect', async () => {
        console.log(`User ${socket.user.name} disconnected`);
        
        connectedUsers.delete(socket.user._id.toString());
        await User.findByIdAndUpdate(socket.user._id, { online: false });

        const users = await User.find({}, 'name email online');
        io.emit('users', users);
    });
});

app.get('/', (req, res) => {
    res.json({ message: 'Chat API Server is running!' });
});

server.listen(PORT, () => {
    console.log(`Server is running on port ${PORT}`);
    console.log(`API available at: http://localhost:${PORT}`);
});

module.exports = app;