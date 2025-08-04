require('dotenv').config(); 
const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const bodyParser = require('body-parser');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const app = express();
app.use(cors());
app.use(bodyParser.json());

const mongoURI = process.env.MONGODB_URI;
const JWT_SECRET = process.env.JWT_SECRET;

mongoose.connect(mongoURI)
  .then(() => {
    console.log('✅ MongoDB Connected');
    mongoose.connection.db.collection('users').deleteMany({
      $or: [
        { email: { $exists: false } },
        { email: null },
        { email: "" }
      ]
    });
  })
  .catch(err => console.error('❌ MongoDB Connection Failed:', err.message));

const userSchema = new mongoose.Schema({
  username: {
    type: String,
    required: [true, 'Username is required'],
    trim: true,
    minlength: 3,
    maxlength: 30
  },
  email: {
    type: String,
    required: [true, 'Email is required'],
    unique: true,
    trim: true,
    lowercase: true,
    match: [/\S+@\S+\.\S+/, 'Invalid email format']
  },
  password: {
    type: String,
    required: [true, 'Password is required'],
    minlength: 6
  },
  role: {
    type: String,
    enum: ['admin', 'user'],
    default: 'user',
    immutable: true 
  }
}, { 
  timestamps: true,
  autoIndex: true 
});

const User = mongoose.model('User', userSchema);

const recipeSchema = new mongoose.Schema({
  title: { 
    type: String, 
    required: [true, 'Title is required'],
    trim: true,
    maxlength: 100 
  },
  ingredients: { 
    type: String, 
    required: [true, 'Ingredients are required'] 
  },
  instructions: { 
    type: String, 
    required: [true, 'Instructions are required'] 
  },
  image: String,
  createdAt: { 
    type: Date, 
    default: Date.now 
  }
});

const Recipe = mongoose.model('Recipe', recipeSchema);

const authenticateJWT = (req, res, next) => {
  const authHeader = req.headers.authorization;
  
  if (!authHeader?.startsWith('Bearer ')) {
    return res.status(401).json({ message: 'Missing authorization token' });
  }

  const token = authHeader.split(' ')[1];
  
  jwt.verify(token, JWT_SECRET, (err, decoded) => {
    if (err) return res.status(403).json({ message: 'Invalid or expired token' });
    req.user = {
      id: decoded.id,
      username: decoded.username,
      role: decoded.role
    };
    next();
  });
};

const handleErrors = (err) => {
  const errors = {};
  
  if (err.code === 11000) {
    const field = Object.keys(err.keyPattern)[0];
    errors[field] = `${field.charAt(0).toUpperCase() + field.slice(1)} already exists`;
    return errors;
  }

  if (err.name === 'ValidationError') {
    Object.values(err.errors).forEach(({ properties }) => {
      errors[properties.path] = properties.message;
    });
  }

  return errors;
};

app.post('/api/signup', async (req, res) => {
  try {
    const { username, email, password, role = 'user' } = req.body;

    if (!username || !email || !password) {
      return res.status(400).json({ message: 'All fields are required' });
    }

    const existingUser = await User.findOne({ email: email.toLowerCase().trim() });
    if (existingUser) {
      return res.status(409).json({ message: 'Email already registered' });
    }

    const hashedPassword = await bcrypt.hash(password, 12);
    const user = await User.create({
      username: username.trim(),
      email: email.toLowerCase().trim(),
      password: hashedPassword,
      role: role === 'admin' ? 'admin' : 'user' 
    });

    const token = jwt.sign(
      { 
        id: user._id, 
        username: user.username, 
        role: user.role 
      },
      JWT_SECRET,
      { expiresIn: '1h' }
    );

    res.status(201).json({
      message: 'User created successfully',
      user: {
        id: user._id,
        username: user.username,
        email: user.email,
        role: user.role
      },
      token
    });

  } catch (err) {
    const errors = handleErrors(err);
    if (Object.keys(errors).length > 0) {
      return res.status(400).json({ errors });
    }
    console.error('Signup Error:', err);
    res.status(500).json({ message: 'Server error during signup' });
  }
});

app.post('/api/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({ message: 'Email and password required' });
    }

    const user = await User.findOne({ email: email.toLowerCase().trim() });
    if (!user) {
      return res.status(401).json({ message: 'Invalid credentials' });
    }

    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) {
      return res.status(401).json({ message: 'Invalid credentials' });
    }

    const token = jwt.sign(
      { 
        id: user._id, 
        username: user.username, 
        role: user.role 
      },
      JWT_SECRET,
      { expiresIn: '1h' }
    );

    res.json({
      token,
      user: {
        id: user._id,
        username: user.username,
        email: user.email,
        role: user.role
      }
    });

  } catch (err) {
    console.error('Login Error:', err);
    res.status(500).json({ message: 'Server error during login' });
  }
});


app.post('/api/recipes', authenticateJWT, async (req, res) => {
  try {
    if (req.user.role !== 'admin') {
      return res.status(403).json({ message: 'Permission denied' });
    }

    const { title, ingredients, instructions, image } = req.body;
    
    if (!title || !ingredients || !instructions) {
      return res.status(400).json({ message: 'Required fields missing' });
    }

    const recipe = await Recipe.create({ 
      title: title.trim(),
      ingredients: ingredients.trim(),
      instructions: instructions.trim(),
      image: image?.trim()
    });

    res.status(201).json(recipe);

  } catch (err) {
    const errors = handleErrors(err);
    if (Object.keys(errors).length > 0) {
      return res.status(400).json({ errors });
    }
    res.status(500).json({ message: 'Server error creating recipe' });
  }
});

app.get('/api/recipes', async (req, res) => {
  try {
    const recipes = await Recipe.find().sort({ createdAt: -1 });
    res.json(recipes);
  } catch (err) {
    res.status(500).json({ message: 'Server error fetching recipes' });
  }
});

app.get('/api/recipes/:id', async (req, res) => {
  try {
    const recipe = await Recipe.findById(req.params.id);
    if (!recipe) return res.status(404).json({ message: 'Recipe not found' });
    res.json(recipe);
  } catch (err) {
    res.status(400).json({ message: 'Invalid recipe ID' });
  }
});

app.put('/api/recipes/:id', authenticateJWT, async (req, res) => {
  try {
    if (req.user.role !== 'admin') {
      return res.status(403).json({ message: 'Permission denied' });
    }

    const { title, ingredients, instructions, image } = req.body;
    const updates = {};

    if (title) updates.title = title.trim();
    if (ingredients) updates.ingredients = ingredients.trim();
    if (instructions) updates.instructions = instructions.trim();
    if (image) updates.image = image.trim();

    const updatedRecipe = await Recipe.findByIdAndUpdate(
      req.params.id,
      updates,
      { new: true, runValidators: true }
    );

    if (!updatedRecipe) return res.status(404).json({ message: 'Recipe not found' });
    res.json(updatedRecipe);

  } catch (err) {
    const errors = handleErrors(err);
    if (Object.keys(errors).length > 0) {
      return res.status(400).json({ errors });
    }
    res.status(500).json({ message: 'Server error updating recipe' });
  }
});

app.delete('/api/recipes/:id', authenticateJWT, async (req, res) => {
  try {
    if (req.user.role !== 'admin') {
      return res.status(403).json({ message: 'Permission denied' });
    }

    const deleted = await Recipe.findByIdAndDelete(req.params.id);
    if (!deleted) return res.status(404).json({ message: 'Recipe not found' });
    res.json({ message: 'Recipe deleted successfully' });

  } catch (err) {
    res.status(400).json({ message: 'Invalid recipe ID' });
  }
});

const port = process.env.PORT || 5000;
app.listen(port, () => {
  console.log(`🚀 Server running on http://localhost:${port}`);
});
