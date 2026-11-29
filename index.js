
require("dotenv").config();

const express = require("express");
const mongoose = require("mongoose");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");

const app = express();
app.use(express.json());

mongoose
  .connect(process.env.MONGO_URI)
  .then(() => console.log("MongoDB connected"))
  .catch((err) => console.log("DB error:", err.message));

const User = mongoose.model(
  "User",
  new mongoose.Schema({
    name: { type: String, required: true },
    email: { type: String, required: true, unique: true, lowercase: true },
    password: { type: String, required: true },
    role: {
      type: String,
      enum: ["student", "organizer", "admin"],
      default: "student",
    },
  })
);

const Event = mongoose.model(
  "Event",
  new mongoose.Schema(
    {
      title: { type: String, required: true },
      description: { type: String, required: true },
      venue: { type: String, required: true },
      date: { type: Date, required: true },
      registrationDeadline: { type: Date, required: true },
      maxCapacity: { type: Number, required: true, min: 1 },
      category: { type: String, required: true },
      organizer: {
        type: mongoose.Schema.Types.ObjectId,
        ref: "User",
        required: true,
      },
      cancelled: { type: Boolean, default: false },
    },
    { timestamps: true }
  )
);

const Registration = mongoose.model(
  "Registration",
  new mongoose.Schema(
    {
      student: {
        type: mongoose.Schema.Types.ObjectId,
        ref: "User",
        required: true,
      },
      event: {
        type: mongoose.Schema.Types.ObjectId,
        ref: "Event",
        required: true,
      },
    },
    { timestamps: true }
  )
);

Registration.schema.index(
  { student: 1, event: 1 },
  { unique: true }
);

const authenticate = (req, res, next) => {
  try {
    const header = req.headers.authorization;

    if (!header || !header.startsWith("Bearer ")) {
      return res.status(401).json({ message: "Token required" });
    }

    const token = header.split(" ")[1];
    const decoded = jwt.verify(token, process.env.JWT_SECRET);

    req.user = decoded;
    next();
  } catch (err) {
    res.status(401).json({ message: "Invalid or expired token" });
  }
};

const authorizeRoles = (...roles) => {
  return (req, res, next) => {
    if (!roles.includes(req.user.role)) {
      return res.status(403).json({ message: "Access denied" });
    }

    next();
  };
};

const validId = (id) => mongoose.isValidObjectId(id);

app.post("/api/auth/register", async (req, res) => {
  try {
    const { name, email, password } = req.body;

    if (!name || !email || !password) {
      return res.status(400).json({ message: "All fields required" });
    }

    if (password.length < 6) {
      return res.status(400).json({
        message: "Password must be at least 6 characters",
      });
    }

    const existingUser = await User.findOne({ email });

    if (existingUser) {
      return res.status(409).json({ message: "Email already exists" });
    }

    const hashedPassword = await bcrypt.hash(password, 10);

    const user = await User.create({
      name,
      email,
      password: hashedPassword,
      role: "student",
    });

    res.status(201).json({
      message: "Registration successful",
      user: {
        id: user._id,
        name: user.name,
        email: user.email,
        role: user.role,
      },
    });
  } catch (err) {
    if (err.code === 11000) {
      return res.status(409).json({ message: "Email already exists" });
    }

    res.status(500).json({ message: err.message });
  }
});

app.post("/api/auth/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    const user = await User.findOne({ email });

    if (!user) {
      return res.status(401).json({ message: "Invalid credentials" });
    }

    const match = await bcrypt.compare(password, user.password);

    if (!match) {
      return res.status(401).json({ message: "Invalid credentials" });
    }

    const token = jwt.sign(
      { id: user._id, role: user.role },
      process.env.JWT_SECRET,
      { expiresIn: "1d" }
    );

    res.json({
      message: "Login successful",
      token,
      user: {
        id: user._id,
        name: user.name,
        email: user.email,
        role: user.role,
      },
    });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.post(
  "/api/events",
  authenticate,
  authorizeRoles("organizer", "admin"),
  async (req, res) => {
    try {
      const {
        title,
        description,
        venue,
        date,
        registrationDeadline,
        maxCapacity,
        category,
      } = req.body;

      if (
        !title ||
        !description ||
        !venue ||
        !date ||
        !registrationDeadline ||
        !maxCapacity ||
        !category
      ) {
        return res.status(400).json({ message: "All fields required" });
      }

      const eventDate = new Date(date);
      const deadline = new Date(registrationDeadline);
      const capacity = Number(maxCapacity);

      if (
        Number.isNaN(eventDate.getTime()) ||
        Number.isNaN(deadline.getTime())
      ) {
        return res.status(400).json({ message: "Invalid event dates" });
      }

      if (deadline >= eventDate) {
        return res.status(400).json({
          message: "Registration deadline must be before event date",
        });
      }

      if (deadline <= new Date()) {
        return res.status(400).json({
          message: "Registration deadline must be in the future",
        });
      }

      if (!Number.isInteger(capacity) || capacity < 1) {
        return res.status(400).json({
          message: "Capacity must be a positive integer",
        });
      }

      const event = await Event.create({
        title,
        description,
        venue,
        date: eventDate,
        registrationDeadline: deadline,
        maxCapacity: capacity,
        category,
        organizer: req.user.id,
      });

      res.status(201).json({
        message: "Event created",
        event,
      });
    } catch (err) {
      res.status(400).json({ message: err.message });
    }
  }
);

app.get("/api/events", async (req, res) => {
  try {
    const { search, category, date, type } = req.query;

    const filter = { cancelled: false };

    if (search) {
      filter.title = { $regex: search, $options: "i" };
    }

    if (category) {
      filter.category = { $regex: category, $options: "i" };
    }

    if (date) {
      const start = new Date(date);

      if (Number.isNaN(start.getTime())) {
        return res.status(400).json({ message: "Invalid date" });
      }

      const end = new Date(start);
      end.setDate(end.getDate() + 1);

      filter.date = { $gte: start, $lt: end };
    }

    if (type === "upcoming") {
      filter.date = { $gte: new Date() };
    } else if (type === "past") {
      filter.date = { $lt: new Date() };
    } else if (type && !["upcoming", "past"].includes(type)) {
      return res.status(400).json({
        message: "type must be upcoming or past",
      });
    }

    const events = await Event.find(filter)
      .populate("organizer", "name email")
      .sort({ date: 1 });

    const eventData = await Promise.all(
      events.map(async (event) => {
        const registered = await Registration.countDocuments({
          event: event._id,
        });

        return {
          ...event.toObject(),
          registeredCount: registered,
          availableSeats: Math.max(0, event.maxCapacity - registered),
        };
      })
    );

    res.json(eventData);
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.get("/api/events/:id", async (req, res) => {
  try {
    if (!validId(req.params.id)) {
      return res.status(400).json({ message: "Invalid event ID" });
    }

    const event = await Event.findById(req.params.id).populate(
      "organizer",
      "name email"
    );

    if (!event) {
      return res.status(404).json({ message: "Event not found" });
    }

    const registeredCount = await Registration.countDocuments({
      event: event._id,
    });

    res.json({
      ...event.toObject(),
      registeredCount,
      availableSeats: Math.max(0, event.maxCapacity - registeredCount),
    });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.put(
  "/api/events/:id",
  authenticate,
  authorizeRoles("organizer", "admin"),
  async (req, res) => {
    try {
      if (!validId(req.params.id)) {
        return res.status(400).json({ message: "Invalid event ID" });
      }

      const event = await Event.findById(req.params.id);

      if (!event) {
        return res.status(404).json({ message: "Event not found" });
      }

      if (
        req.user.role !== "admin" &&
        event.organizer.toString() !== req.user.id
      ) {
        return res.status(403).json({
          message: "You can manage only your own events",
        });
      }

      const allowedFields = [
        "title",
        "description",
        "venue",
        "date",
        "registrationDeadline",
        "maxCapacity",
        "category",
        "cancelled",
      ];

      for (const field of allowedFields) {
        if (req.body[field] !== undefined) {
          event[field] = req.body[field];
        }
      }

      if (
        event.date &&
        event.registrationDeadline &&
        new Date(event.registrationDeadline) >= new Date(event.date)
      ) {
        return res.status(400).json({
          message: "Registration deadline must be before event date",
        });
      }

      if (
        !Number.isInteger(Number(event.maxCapacity)) ||
        Number(event.maxCapacity) < 1
      ) {
        return res.status(400).json({
          message: "Capacity must be a positive integer",
        });
      }

      const registeredCount = await Registration.countDocuments({
        event: event._id,
      });

      if (event.maxCapacity < registeredCount) {
        return res.status(400).json({
          message: "Capacity cannot be less than current registrations",
        });
      }

      await event.save();

      res.json({
        message: "Event updated",
        event,
      });
    } catch (err) {
      res.status(400).json({ message: err.message });
    }
  }
);

app.delete(
  "/api/events/:id",
  authenticate,
  authorizeRoles("organizer", "admin"),
  async (req, res) => {
    try {
      if (!validId(req.params.id)) {
        return res.status(400).json({ message: "Invalid event ID" });
      }

      const event = await Event.findById(req.params.id);

      if (!event) {
        return res.status(404).json({ message: "Event not found" });
      }

      if (
        req.user.role !== "admin" &&
        event.organizer.toString() !== req.user.id
      ) {
        return res.status(403).json({
          message: "You can manage only your own events",
        });
      }

      event.cancelled = true;
      await event.save();

      res.json({ message: "Event cancelled", event });
    } catch (err) {
      res.status(500).json({ message: err.message });
    }
  }
);

app.post(
  "/api/events/:id/register",
  authenticate,
  authorizeRoles("student"),
  async (req, res) => {
    try {
      const eventId = req.params.id;

      if (!validId(eventId)) {
        return res.status(400).json({ message: "Invalid event ID" });
      }

      const event = await Event.findById(eventId);

      if (!event || event.cancelled) {
        return res.status(404).json({ message: "Event unavailable" });
      }

      if (event.date <= new Date()) {
        return res.status(400).json({
          message: "Registration is not available for past events",
        });
      }

      if (event.registrationDeadline <= new Date()) {
        return res.status(400).json({
          message: "Registration deadline has passed",
        });
      }

      const existing = await Registration.findOne({
        student: req.user.id,
        event: eventId,
      });

      if (existing) {
        return res.status(409).json({
          message: "Already registered for this event",
        });
      }

      const count = await Registration.countDocuments({ event: eventId });

      if (count >= event.maxCapacity) {
        return res.status(400).json({ message: "Event is full" });
      }

      const registration = await Registration.create({
        student: req.user.id,
        event: eventId,
      });

      res.status(201).json({
        message: "Registered for event successfully",
        registration,
      });
    } catch (err) {
      if (err.code === 11000) {
        return res.status(409).json({
          message: "Already registered for this event",
        });
      }

      res.status(500).json({ message: err.message });
    }
  }
);

app.get("/api/registrations/my", authenticate, async (req, res) => {
  try {
    const registrations = await Registration.find({
      student: req.user.id,
    })
      .populate("event")
      .sort({ createdAt: -1 });

    res.json(registrations);
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.delete(
  "/api/registrations/:id",
  authenticate,
  authorizeRoles("student"),
  async (req, res) => {
    try {
      if (!validId(req.params.id)) {
        return res.status(400).json({ message: "Invalid registration ID" });
      }

      const registration = await Registration.findById(req.params.id).populate(
        "event"
      );

      if (!registration) {
        return res.status(404).json({ message: "Registration not found" });
      }

      if (registration.student.toString() !== req.user.id) {
        return res.status(403).json({
          message: "You can cancel only your own registration",
        });
      }

      if (!registration.event || registration.event.cancelled) {
        return res.status(400).json({
          message: "Registration cannot be cancelled",
        });
      }

      if (registration.event.date <= new Date()) {
        return res.status(400).json({
          message: "Past event registration cannot be cancelled",
        });
      }

      await registration.deleteOne();

      res.json({ message: "Registration cancelled" });
    } catch (err) {
      res.status(500).json({ message: err.message });
    }
  }
);

app.get(
  "/api/events/:id/registrations",
  authenticate,
  authorizeRoles("organizer", "admin"),
  async (req, res) => {
    try {
      if (!validId(req.params.id)) {
        return res.status(400).json({ message: "Invalid event ID" });
      }

      const event = await Event.findById(req.params.id);

      if (!event) {
        return res.status(404).json({ message: "Event not found" });
      }

      if (
        req.user.role !== "admin" &&
        event.organizer.toString() !== req.user.id
      ) {
        return res.status(403).json({
          message: "You can view registrations only for your own events",
        });
      }

      const { search } = req.query;

      const registrations = await Registration.find({
        event: event._id,
      }).populate("student", "name email");

      let filtered = registrations;

      if (search) {
        const term = search.toLowerCase();

        filtered = registrations.filter((r) => {
          const student = r.student;

          return (
            student &&
            (student.name.toLowerCase().includes(term) ||
              student.email.toLowerCase().includes(term))
          );
        });
      }

      res.json({
        event: event.title,
        totalRegistrations: registrations.length,
        availableSeats: Math.max(
          0,
          event.maxCapacity - registrations.length
        ),
        registrations: filtered,
      });
    } catch (err) {
      res.status(500).json({ message: err.message });
    }
  }
);

app.get(
  "/api/organizer/events",
  authenticate,
  authorizeRoles("organizer", "admin"),
  async (req, res) => {
    try {
      const filter =
        req.user.role === "admin"
          ? {}
          : { organizer: req.user.id };

      const events = await Event.find(filter).sort({ date: 1 });

      const dashboard = await Promise.all(
        events.map(async (event) => {
          const count = await Registration.countDocuments({
            event: event._id,
          });

          return {
            ...event.toObject(),
            totalRegistrations: count,
            availableSeats: Math.max(0, event.maxCapacity - count),
          };
        })
      );

      res.json(dashboard);
    } catch (err) {
      res.status(500).json({ message: err.message });
    }
  }
);

app.get("/", (req, res) => {
  res.send("College Event API is running");
});

const PORT = process.env.PORT || 5000;

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
